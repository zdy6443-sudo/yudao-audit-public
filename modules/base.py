# -*- coding: utf-8 -*-
"""测试模块基类。所有模块通过 ctx 共享配置、客户端、结果与发现项。"""
import re


class BaseModule:
    name = "base"

    def __init__(self, ctx):
        self.ctx = ctx
        self.cfg = ctx.cfg
        self.c = ctx.client
        self.R = ctx.result
        self.F = ctx.findings

    def upath(self, p):
        """把接口清单/用例里的路径补全为可请求的 URL 路径。

        规则：
          1) 模板变量、路径参数统一替换为 1（避免 400）；
          2) api_prefix 为空 → 原样返回（通用平台常见：接口直接在根下，如 /api/users）；
          3) 已带 api_prefix 或 extra_prefixes 之一 → 不再重复添加；
          4) 其余情况才补前缀。

        早期版本在 api_prefix 置空时仍会回退到 /admin-api，导致非芋道平台全量 404，已修正。
        """
        if not p:
            return p
        p = re.sub(r"\{[^}]+\}", "1", str(p))
        p = re.sub(r":[a-zA-Z_]+", "1", p)
        if not p.startswith("/"):
            p = "/" + p
        prefix = (self.cfg.get("target.api_prefix") or "").rstrip("/")
        known = [str(x).rstrip("/") for x in (self.cfg.get("target.extra_prefixes") or []) if x]
        for pre in known:
            if pre and (p == pre or p.startswith(pre + "/")):
                return p
        # 芋道二创平台常同时存在 /app-api、/wapp-api、/home-api、/rpc-api 等多套前缀。
        # 首段形如 xxx-api 的说明该路径已自带命名空间，不能再套 /admin-api。
        head = p.split("/", 2)[1] if len(p.split("/", 2)) > 1 else ""
        if head == "api" or head.endswith("-api"):
            return p
        if not prefix:
            return p
        if p == prefix or p.startswith(prefix + "/"):
            return p
        return prefix + p

    def is_yudao(self):
        return (self.cfg.get("target.profile") or "yudao").lower() == "yudao"

    def is_destructive(self, p):
        """路径是否属于"有副作用"的一类（删除/退款/重启/上传等）。

        全量扫描会对着几千条接口无差别发请求；像 /xxx/delete、/xxx/refund 这种路径即使
        HTTP 方法不对，也可能被后端按 GET 兜底执行，造成真实数据变更。命中即跳过探测。
        """
        pat = self.cfg.get("scan.skip_path_regex") or ""
        if not pat or not p:
            return False
        return bool(re.search(pat, str(p), re.I))

    def save(self):
        self.ctx.save()

    def log(self, *args):
        print("[%s]" % self.name, *args, flush=True)

    def run(self):
        raise NotImplementedError

    def safe(self, sid, title, conclusion):
        self.ctx.safe_items.append((sid, title, conclusion))

    def optional(self, name):
        """取可选依赖模块。未安装返回 None，并自动登记为本轮跳过。

        约定用法（模块里必须按这个形状写，不要自己 try import）：

            schemathesis = self.optional("schemathesis")
            if schemathesis is None:
                return

        这样缺包只是少跑一个模块，不会让整轮扫描失败，报告里也会写明原因。
        """
        from core.optional import get, state
        mod = get(name)
        if mod is None:
            info = state(name)
            self.skip_capability(
                info.get("capability") or name,
                "未安装 %s（%s）" % (name, info.get("error") or "导入失败"),
            )
        return mod

    def skip_capability(self, capability, reason):
        """登记一项本轮没能执行的能力。

        报告会单列「未覆盖能力」一节。这不是为了好看，而是为了避免
        「以为测过了、其实没跑」——缺账号、缺依赖、被熔断，都必须显式说出来，
        否则报告的覆盖率就是虚的。
        """
        self.ctx.result.setdefault("skipped_capabilities", []).append({
            "module": self.name,
            "capability": capability,
            "reason": reason,
        })
        self.log("跳过：%s —— %s" % (capability, reason))

    def cleanup(self, key, value):
        self.ctx.cleanup[key] = value

    @property
    def write_mode(self):
        """是否开启写入验证模式（真实写入、污染环境、依赖开发重建）。"""
        return bool(self.cfg.get("scan.write_mode"))

    def record_write(self, action, target, detail="", cleanup="待处理"):
        """登记一次真实写入到统一清单（写入 result JSON + 报告章节）。"""
        return self.ctx.record_write(self.name, action, target, detail, cleanup)
