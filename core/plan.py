# -*- coding: utf-8 -*-
"""统一的测试计划与计数源。

解决的是一类很隐蔽的问题：同一个报告里出现"2533 条路径 / 2589 条用例 / 2263 条已测"，
读者无法判断它们能不能相减。根因是"生成用例"和"执行探测"各自计数，量纲不同却混在一起比。

Plan 把三件事收敛到一处：
  · 声明了多少路径、因为风险跳过了多少、实际测了多少 —— 都是路径级；
  · 用例数单独记，并显式声明它是"路径 × 方法"展开数，不可与路径级数字相减；
  · 每条路径的结论分布也由它汇总。

报告里的数字只从 Plan.stats() 取，不再各处自己算。
"""
import json
import os


class Plan:
    def __init__(self, name="api_probe"):
        self.name = name
        self._paths = []          # 去重后的路径（按 upath 归一）
        self._seen = set()
        self._skipped = {}        # path -> reason
        self.cases_total = 0      # 用例数（路径 × 方法），与路径数不同量纲
        self.case_source = ""

    # ---------- 收集 ----------
    def add(self, path, source="", req_path=None):
        if not path:
            return
        key = req_path or path
        if key in self._seen:
            return
        self._seen.add(key)
        self._paths.append({"path": path, "req_path": key, "source": source})

    def add_cases(self, n, source=""):
        try:
            n = int(n or 0)
        except Exception:
            n = 0
        if n > self.cases_total:
            self.cases_total = n
            self.case_source = source

    def skip(self, path, reason):
        self._skipped[path] = reason

    # ---------- 查询 ----------
    @property
    def paths(self):
        return [x["path"] for x in self._paths]

    @property
    def planned(self):
        return [x for x in self._paths if x["path"] not in self._skipped]

    def __len__(self):
        return len(self._paths)

    # ---------- 统计 ----------
    def stats(self, rows=None, verdict_tally=None):
        """rows 为已探测记录（含 verdict 字段）。数字只在这里算一次。"""
        rows = rows or []
        tested = len(rows)
        exist = sum(1 for r in rows if r.get("exist"))
        open_n = sum(1 for r in rows if r.get("verdict") == "open")
        review = sum(1 for r in rows if r.get("verdict") == "review")
        st = {
            "paths_declared": len(self._paths),
            "paths_skipped": len(self._skipped),
            "paths_planned": len(self.planned),
            "paths_tested": tested,
            "paths_exist": exist,
            "paths_open": open_n,
            "paths_review": review,
            "cases_total": self.cases_total,
            "case_source": self.case_source,
            "basis": "路径级与用例级不可相减：paths_* 按路径计；cases_total 为路径×方法展开数",
        }
        if verdict_tally:
            st["verdicts"] = dict(verdict_tally)
        if self._paths and self.cases_total:
            st["cases_per_path"] = round(self.cases_total / float(len(self._paths)), 2)
        return st

    def skipped_list(self, limit=300):
        return [{"path": p, "reason": r} for p, r in list(self._skipped.items())[:limit]]

    # ---------- 持久化 ----------
    def to_dict(self):
        return {"name": self.name, "paths": self._paths,
                "skipped": [{"path": p, "reason": r} for p, r in self._skipped.items()],
                "cases_total": self.cases_total, "case_source": self.case_source}

    @classmethod
    def from_dict(cls, d):
        p = cls((d or {}).get("name") or "api_probe")
        p._paths = list((d or {}).get("paths") or [])
        p._seen = set(x.get("req_path") or x.get("path") for x in p._paths)
        p._skipped = {x["path"]: x.get("reason") for x in ((d or {}).get("skipped") or [])}
        p.cases_total = int((d or {}).get("cases_total") or 0)
        p.case_source = (d or {}).get("case_source") or ""
        return p

    def save(self, path):
        d = os.path.dirname(os.path.abspath(path))
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, ensure_ascii=False, indent=1)

    @classmethod
    def load(cls, path):
        if not path or not os.path.exists(path):
            return None
        try:
            return cls.from_dict(json.load(open(path, encoding="utf-8")))
        except Exception:
            return None
