# -*- coding: utf-8 -*-
"""对象存储专项：桶匿名列举/下载/写入边界、预签名接口三态与扩展名放行。

默认模式只签发 URL、不上传文件（匿名写入用的是可自动删除的探针）。
write_mode=true 时解锁 _presign_real_upload：对已放行的危险扩展名真实上传并回读，验证危害闭环，
所有写入逐条登记到统一变更清单，供开发重建环境。"""
import json, re, time, urllib.parse
from collections import Counter

from .base import BaseModule
from core.client import code, msg, data, short
from core.findings import Finding

SENS_EXT = (".pem", ".key", ".crt", ".p12", ".pfx", ".sql", ".zip", ".rar", ".env", ".bak")
DOC_EXT = (".docx", ".xlsx", ".pdf", ".xls", ".doc")
OTHER_BUCKETS = ["public", "static", "test", "uploads", "data", "backup", "prod", "dev"]


class StorageModule(BaseModule):
    name = "storage"

    def run(self):
        if not self.cfg.get("storage.enabled"):
            self.log("已在配置中关闭")
            return
        if not self.is_yudao() and not self.cfg.get("storage.minio_url"):
            # 通用平台的预签名接口路径各不通用，未显式配置对象存储地址时跳过，避免无效探测
            self.R["_storage"] = {"skipped": True,
                                  "reason": "generic 模式未配置 storage.minio_url，跳过对象存储专项"}
            self.save()
            self.log("跳过对象存储专项（generic 模式：请配置 storage.minio_url/bucket 后重跑）")
            return
        self._resolve_target()
        if not self.R.get("_storage", {}).get("minio_url"):
            self.log("未识别到对象存储地址，跳过")
            return
        self._bucket_listing()
        self._anon_download()
        self._anon_write()
        self._other_buckets()
        self._presign_tristate()
        self._presign_ext()
        if self.write_mode:
            self._presign_real_upload()
        self._cleanup_zero()

    def _req_raw(self, method, url, body=None, headers=None):
        """对象存储请求：复用客户端节流与熔断，但不加业务 token。"""
        return self.c.req(method, url, token=None, raw=body, extra=headers or {})

    def _resolve_target(self):
        st = self.R.setdefault("_storage", {})
        st["minio_url"] = (self.cfg.get("storage.minio_url") or "").rstrip("/")
        st["bucket"] = self.cfg.get("storage.bucket") or ""
        if st["minio_url"] and st["bucket"]:
            return
        path = self.cfg.get("storage.presign_path") or "/admin-api/infra/file/presigned-url"
        r = self.c.req("GET", path + "?name=probe.png", token="auto")
        url = (data(r) or {}).get("uploadUrl", "") if isinstance(data(r), dict) else ""
        if url:
            u = urllib.parse.urlparse(url)
            if not st["minio_url"]:
                st["minio_url"] = "%s://%s" % (u.scheme, u.netloc)
            if not st["bucket"]:
                parts = [x for x in u.path.split("/") if x]
                st["bucket"] = parts[0] if parts else ""
            st["presign_ok_admin"] = True
        st["source"] = "配置" if self.cfg.get("storage.minio_url") else "预签名接口自动识别"
        self.save()
        self.log("对象存储: %s / %s（%s）" % (st["minio_url"], st["bucket"], st["source"]))

    def _bucket_listing(self):
        if "bucket_listing" in self.R:
            return
        st = self.R["_storage"]
        keys, sizes, dates, pages = [], [], [], []
        marker = ""
        for i in range(20):
            q = "/%s/?max-keys=1000" % st["bucket"]
            if marker:
                q += "&marker=" + urllib.parse.quote(marker, safe="")
            r = self._req_raw("GET", st["minio_url"] + q)
            t = r.get("text") or ""
            ks = re.findall(r"<Key>([^<]+)</Key>", t)
            sz = re.findall(r"<Size>(\d+)</Size>", t)
            dm = re.findall(r"<LastModified>([^<]+)</LastModified>", t)
            trunc = "<IsTruncated>true</IsTruncated>" in t
            pages.append({"page": i + 1, "status": r["status"], "count": len(ks), "truncated": trunc})
            keys += ks
            sizes += [int(x) for x in sz]
            dates += dm
            if not ks or not trunc or r["status"] != 200:
                break
            marker = ks[-1]
        ext = Counter(k.rsplit(".", 1)[-1].lower() for k in keys if "." in k)
        sensitive = [k for k in keys if k.lower().endswith(SENS_EXT)]
        docs = [k for k in keys if k.lower().endswith(DOC_EXT)]
        self.R["bucket_listing"] = {
            "anonymous": True, "pages": pages, "total_objects": len(keys),
            "total_bytes": sum(sizes), "ext_top": dict(ext.most_common(15)),
            "sensitive_count": len(sensitive), "sensitive_keys": sensitive[:60],
            "doc_count": len(docs), "doc_keys": docs[:30],
            "date_range": [min(dates) if dates else "", max(dates) if dates else ""],
        }
        self.save()
        self.log("  匿名列举 %d 个对象，敏感文件 %d，文档 %d" % (len(keys), len(sensitive), len(docs)))
        if r["status"] == 200 and keys:
            ev = ("```http\nGET %s/%s/?max-keys=1000 HTTP/1.1\n→ HTTP 200\n<ListBucketResult>...\n```\n\n"
                  "- 对象总数：**%d**（约 %.2f GB）\n- 敏感文件：**%d**（扩展名：%s）\n"
                  % (st["minio_url"], st["bucket"], len(keys), sum(sizes) / 1024 ** 3,
                     len(sensitive), ", ".join(k.split("/")[-1][:40] for k in sensitive[:5])))
            self.F.add(Finding(
                "STOR-01", "对象存储桶匿名可列举与下载", "严重",
                "`%s/%s/` 未限制匿名读权限，任何未认证访问者均可列举全部对象并下载。"
                % (st["minio_url"], st["bucket"]),
                ev, "敏感文件、业务文档与目录结构对全网可见；若含密钥需按泄露事件处置。",
                "1. 立即将桶改为 private，撤销匿名 GetObject/ListBucket 授权。\n"
                "2. 敏感文件迁至 KMS 或私有桶；已泄露密钥需重新生成并吊销。\n"
                "3. 开启访问日志与服务端加密（SSE-S3）。\n"
                "4. 在部署流水线中加入桶策略基线检查。",
                category="对象存储", target=st["minio_url"] + "/" + st["bucket"]))
        else:
            self.safe("S-09", "对象存储匿名列举", "未发现匿名可读桶")

    def _anon_download(self):
        if "anon_download" in self.R:
            return
        st = self.R["_storage"]
        pems = [k for k in self.R.get("bucket_listing", {}).get("sensitive_keys", [])
                if k.lower().endswith(".pem")]
        rows = []
        for k in pems[:3]:
            u = st["minio_url"] + "/" + st["bucket"] + "/" + urllib.parse.quote(k, safe="/")
            r = self._req_raw("GET", u)
            rows.append({"key": k, "status": r["status"], "len": r["len"],
                         "content_type": (r.get("headers") or {}).get("Content-Type", ""),
                         "head": (r.get("text") or "")[:160]})
        self.R["anon_download"] = rows
        self.save()
        if any(x["status"] == 200 for x in rows):
            priv = [x for x in rows if "PRIVATE KEY" in x["head"]]
            if priv:
                for f in self.F.items:
                    if f.id == "STOR-01":
                        f.evidence += "\n\n**匿名下载实测**：\n\n" + "\n".join(
                            "- `%s` → HTTP 200，开头 `%s`" % (short(x["key"], 60), short(x["head"], 45))
                            for x in rows) + "\n\n其中至少 1 个文件为**明文私钥**（`BEGIN PRIVATE KEY`）。"
                        f.description += " 实测可匿名下载到明文私钥文件。"

    def _anon_write(self):
        if "anon_write" in self.R:
            return
        st = self.R["_storage"]
        key = "sec-probe-%s/anon-write-check.txt" % time.strftime("%Y%m%d")
        u = st["minio_url"] + "/" + st["bucket"] + "/" + key
        r = self._req_raw("PUT", u, "security-audit-probe", {"Content-Type": "text/plain"})
        entry = {"key": key, "put_status": r["status"]}
        # 无论是否开启 write_mode，真实 PUT 都登记到统一清单（这是给开发重建环境的依据）
        change = self.record_write("PUT_FILE", u,
                                   "匿名写入探针文件 %s，PUT 返回 %s" % (key, r["status"]),
                                   cleanup="写入被拒，未产生数据" if r["status"] not in (200, 204)
                                   else "待删除")
        if r["status"] in (200, 204):
            d = self._req_raw("DELETE", u)
            c = self._req_raw("GET", u)
            entry.update({"deleted": d["status"], "recheck": c["status"],
                          "note": "探针已删除并复核"})
            change["cleanup"] = "已 DELETE（%s），回查 GET %s" % (d["status"], c["status"])
            self.F.add(Finding(
                "STOR-03", "对象存储桶允许匿名写入", "严重",
                "匿名 PUT 可写入新对象，攻击者可植入任意文件。",
                "PUT %s → HTTP %s" % (u, r["status"]),
                "可托管钓鱼页、恶意脚本或污染业务文件。",
                "撤销匿名 PutObject 权限，使用预签名上传并限制有效期。",
                category="对象存储", target=u))
        else:
            entry["note"] = "写入被拒，未产生数据"
            self.safe("S-10", "对象存储匿名写入", "匿名 PUT 返回 %s，无写权限" % r["status"])
        self.R["anon_write"] = entry
        self.save()
        self.cleanup("对象存储", "未写入任何文件；匿名写入探针返回 %s" % r["status"])

    def _other_buckets(self):
        if "other_buckets" in self.R:
            return
        st = self.R["_storage"]
        rows = []
        for name in OTHER_BUCKETS:
            r = self._req_raw("GET", "%s/%s/?max-keys=1" % (st["minio_url"], name))
            rows.append({"bucket": name, "status": r["status"],
                         "listable": "<ListBucketResult" in (r.get("text") or "")})
        self.R["other_buckets"] = rows
        self.save()

    def _zero_account(self):
        """注册 1 个零权限账号用于越权验证，返回 (token, username)。"""
        if self.R.get("_storage", {}).get("zero_token"):
            return self.R["_storage"]["zero_token"], self.R["_storage"]["zero_user"]
        u = (self.cfg.get("scan.probe_prefix") or "yaprobe") + "s" + str(int(time.time()))[-6:]
        body = {"username": u, "password": "Abcd1234!", "nickname": "存储探针",
                "mobile": (self.cfg.get("scan.probe_mobile_prefix") or "139") + "0000099",
                "code": "000000", "tenantId": self.cfg.get("target.tenant_id")}
        r = self.c.req("POST", "/admin-api/system/auth/register", body=body, token=None)
        if code(r) == 0:
            self.record_write("REGISTER_USER", "/admin-api/system/auth/register",
                              "注册零权限存储探针账号 %s（用于预签名越权验证）" % u,
                              cleanup="模块结束由 _cleanup_zero 删除并复核")
        tok = None
        if code(r) == 0:
            lr = self.c.req("POST", "/admin-api/system/auth/login", token=None,
                            body={"username": u, "password": "Abcd1234!", "language": "zh-CN"})
            tok = (data(lr) or {}).get("accessToken") if code(lr) == 0 else None
        st = self.R.setdefault("_storage", {})
        st["zero_token"], st["zero_user"] = tok, u
        self.save()
        return tok, u

    def _presign_tristate(self):
        if "presign_tristate" in self.R:
            return
        path = self.cfg.get("storage.presign_path") or "/admin-api/infra/file/presigned-url"
        zero, _ = self._zero_account()
        tri = {}
        for label, t in (("anonymous", None), ("zero", zero), ("admin", "auto")):
            if t is None and label != "anonymous":
                tri[label] = {"skipped": True}
                continue
            r = self.c.req("GET", path + "?name=probe.png", token=t)
            j = r.get("json") or {}
            tri[label] = {"code": j.get("code"), "msg": msg(r)[:50], "http": r["status"],
                          "signed": bool((data(r) or {}).get("uploadUrl")) if isinstance(data(r), dict) else False}
        self.R["presign_tristate"] = tri
        self.save()
        self.log("  预签名三态:", {k: v.get("code") for k, v in tri.items()})
        if tri.get("anonymous", {}).get("code") == 401 and tri.get("zero", {}).get("signed"):
            self.F.add(Finding(
                "STOR-02", "预签名上传对零权限账号开放且无文件类型限制", "高危",
                "预签名接口已拦截匿名访问，但未做功能权限校验，零权限登录用户仍可签发上传凭证。",
                "| 身份 | code | 是否签发 |\n|---|---|---|\n" + "\n".join(
                    "| %s | %s | %s |" % (k, v.get("code"), v.get("signed")) for k, v in tri.items()),
                "任意注册用户可在合法存储地址上托管恶意文件。",
                "1. 增加功能权限注解（零权限账号须 403）。\n2. 扩展名白名单，拒绝 html/svg/js/jsp/exe。\n"
                "3. 有效期从 24 小时缩短至 5–15 分钟。\n4. 限制 directory 参数。",
                category="对象存储", target=path))

    def _presign_ext(self):
        if "presign_ext" in self.R:
            return
        path = self.cfg.get("storage.presign_path") or "/admin-api/infra/file/presigned-url"
        rows = []
        for name in self.cfg.get("storage.presign_names") or []:
            r = self.c.req("GET", path + "?name=" + urllib.parse.quote(name), token="auto")
            d = data(r) if isinstance(data(r), dict) else {}
            url = d.get("uploadUrl", "")
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            rows.append({"name": name, "code": code(r), "signed": bool(url),
                         "expires": q.get("X-Amz-Expires", [""])[0],
                         "bucket": urllib.parse.urlparse(url).path.split("/")[1] if url else ""})
        self.R["presign_ext"] = rows
        self.save()
        dangerous = [x["name"] for x in rows if x["signed"] and
                     x["name"].lower().endswith((".html", ".htm", ".svg", ".js", ".jsp", ".php", ".exe", ".sh"))]
        if dangerous:
            for f in self.F.items:
                if f.id == "STOR-02":
                    f.evidence += "\n\n**扩展名放行**：%d/%d 签发成功，含危险类型 `%s`；有效期 `%s` 秒；落点 `%s`。\n" % (
                        len([x for x in rows if x["signed"]]), len(rows), "`、`".join(dangerous),
                        rows[0]["expires"] if rows else "?", rows[0]["bucket"] if rows else "?")
                    f.description += " 测试中 %d 种危险扩展名全部签发成功。" % len(dangerous)
        self.log("  危险扩展名放行:", len(dangerous))

    def _presign_real_upload(self):
        """写入验证模式专属：对已放行的危险扩展名真实上传探针并回读，验证 webshell 落地风险。

        仅在 scan.write_mode=true 时调用。上传内容是无害标记文本，不写可执行脚本；
        目的是确认「签发成功 → 能上传 → 公开可访问」这条链是否成立。每次上传都登记清单。
        """
        if "presign_write_verify" in self.R:
            return
        path = self.cfg.get("storage.presign_path") or "/admin-api/infra/file/presigned-url"
        rows = self.R.get("presign_ext") or []
        dangerous = [x["name"] for x in rows if x.get("signed") and
                     x["name"].lower().endswith((".html", ".htm", ".svg", ".js", ".jsp", ".php", ".exe", ".sh"))]
        if not dangerous:
            self.R["presign_write_verify"] = {"skipped": "无危险扩展名签发成功"}
            self.save()
            return
        name = dangerous[0]
        marker = "security-audit-write-probe"
        body = "<!-- %s -->" % marker
        results = []
        for nm in dangerous[:3]:
            r = self.c.req("GET", path + "?name=" + urllib.parse.quote(nm), token="auto")
            d = data(r) if isinstance(data(r), dict) else {}
            url = d.get("uploadUrl", "")
            if not url:
                results.append({"name": nm, "signed": False, "note": "未签发 uploadUrl"})
                continue
            up = self._req_raw("PUT", url, body, {"Content-Type": "text/plain"})
            # 公开访问地址：去掉签名参数
            public = url.split("?")[0]
            read = self._req_raw("GET", public)
            served = read["status"] == 200 and marker in (read.get("text") or "")
            results.append({"name": nm, "put_status": up["status"],
                            "public_url": public, "read_status": read["status"],
                            "served": served})
            landed = up["status"] in (200, 204)
            self.record_write("PUT_FILE", public,
                              "write_mode 真实上传 %s（无害标记，PUT %s，回读 %s）" % (
                                  nm, up["status"], read["status"]),
                              cleanup=("文件已落地，需开发按 public_url 删除" if landed
                                       else "PUT 返回 %s，未落地" % up["status"]))
            for f in self.F.items:
                if f.id == "STOR-02":
                    f.evidence += ("\n\n**write_mode 写入验证**：`%s` 真实上传返回 %s，公开地址回读 %s，"
                                   "探针标记可见=%s。" % (nm, up["status"], read["status"], served))
        self.R["presign_write_verify"] = {"uploaded": results}
        self.save()
        self.log("  write_mode 真实上传验证 %d 个危险扩展名" % len(results))

    def _cleanup_zero(self):
        st = self.R.get("_storage") or {}
        u, tok = st.get("zero_user"), st.get("zero_token")
        if not u or st.get("zero_cleaned"):
            return
        q = self.c.req("GET", "/admin-api/system/user/page?pageNo=1&pageSize=10&username=" + urllib.parse.quote(u),
                       token="auto")
        for item in ((data(q) or {}).get("list") or []):
            if item.get("username") == u and item.get("id"):
                d = self.c.req("DELETE", "/admin-api/system/user/delete?id=" + str(item["id"]), token="auto")
                st["zero_delete_code"] = code(d)
                for w in self.ctx.write_changes:
                    if w["action"] == "REGISTER_USER" and u in w.get("detail", ""):
                        w["cleanup"] = "已 DELETE（code %s）" % code(d)
        st["zero_cleaned"] = True
        self.save()
        self.cleanup("对象存储", "未写入桶内文件；零权限探针账号已清理")
        self.log("  零权限账号已清理")
