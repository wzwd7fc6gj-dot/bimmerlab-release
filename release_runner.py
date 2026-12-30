# -*- coding: utf-8 -*-
"""BimmerLab 云端发布执行器（GitHub Actions）。

手机管理后台提交审核/发版任务后，由 Worker 触发本工作流。
本脚本从 Worker 拉取待处理任务，使用 GitHub Actions Secret 中的打包密钥，
按 VIN 重签并上传到更新站点，全程不需要本地电脑在线。
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import update_publisher as up  # noqa: E402

DEFAULT_VIN = "LBV8V5107GMD64354"
UA = "BimmerLab-GitHubRelease/1.0"
MAX_ROUNDS = 14
MAX_ITEMS = 20
EMPTY_WAIT_ROUNDS = 10
EMPTY_WAIT_SECONDS = 8


class ApiError(Exception):
    pass


def now_text() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def log(msg: str) -> None:
    print("[%s] %s" % (now_text(), msg), flush=True)


def norm_ver(v) -> str:
    s = str(v or "").strip().lower()
    return s[1:] if s.startswith("v") else s


def load_config() -> dict:
    site = str(os.environ.get("BIMBER_SITE") or "https://bimmerlab-update.us.ci/").strip()
    if not site.endswith("/"):
        site += "/"
    admin_key = str(os.environ.get("BIMBER_ADMIN_KEY") or "").strip()
    update_token = str(os.environ.get("BIMBER_UPDATE_TOKEN") or "").strip()
    if not admin_key:
        raise RuntimeError("缺少 GitHub Secret：BIMBER_ADMIN_KEY")
    if not update_token:
        raise RuntimeError("缺少 GitHub Secret：BIMBER_UPDATE_TOKEN")
    return {
        "site": site,
        "admin_key": admin_key,
        "update_token": update_token,
        "run_url": str(os.environ.get("GITHUB_RUN_URL") or "").strip(),
        "pack_data_dir": str(ROOT / "pack_data"),
        "out_dir": str(ROOT / "out"),
    }


def scrub(text: str, cfg: dict) -> str:
    s = str(text or "")
    for secret in (cfg.get("admin_key"), cfg.get("update_token")):
        if secret:
            s = s.replace(str(secret), "***")
    return s.strip()


class Client:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.site = cfg["site"]
        self.admin_key = cfg["admin_key"]
        self.run_url = cfg.get("run_url", "")

    def api(self, method: str, path: str, body=None, timeout: int = 40):
        data = None
        headers = {
            "Authorization": "Bearer " + self.admin_key,
            "User-Agent": UA,
            "Accept": "application/json",
        }
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        req = urllib.request.Request(self.site + path.lstrip("/"), data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as res:
                raw = res.read()
        except urllib.error.HTTPError as e:
            raw = e.read()
            msg = "HTTP %s" % e.code
            try:
                obj = json.loads(raw.decode("utf-8", "replace"))
                msg = str(obj.get("msg") or obj.get("error") or msg)
            except Exception:
                pass
            raise ApiError(msg)
        except Exception as e:
            raise ApiError(str(e) or "网络请求失败")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            raise ApiError("接口返回不是有效 JSON")
        if not isinstance(obj, dict) or obj.get("ok") is False:
            raise ApiError(str(obj.get("msg") if isinstance(obj, dict) else "") or "接口返回失败")
        return obj

    def download_master(self, file_key: str, timeout: int = 90) -> bytes:
        url = self.site + "api/admin/release/master?" + urllib.parse.urlencode({"file": file_key})
        req = urllib.request.Request(url, headers={
            "Authorization": "Bearer " + self.admin_key,
            "User-Agent": UA,
        })
        try:
            with urllib.request.urlopen(req, timeout=timeout) as res:
                blob = res.read()
                ctype = str(res.headers.get("Content-Type") or "")
        except urllib.error.HTTPError as e:
            raw = e.read()
            msg = "HTTP %s" % e.code
            try:
                obj = json.loads(raw.decode("utf-8", "replace"))
                msg = str(obj.get("msg") or obj.get("error") or msg)
            except Exception:
                pass
            raise ApiError(msg)
        if "application/json" in ctype and blob[:1] == b"{":
            try:
                obj = json.loads(blob.decode("utf-8", "replace"))
                if obj.get("ok") is False:
                    raise ApiError(str(obj.get("msg") or "下载母包失败"))
            except ApiError:
                raise
            except Exception:
                pass
        if not blob.startswith(b"BOTAENC1"):
            raise ApiError("母包下载失败：文件不是有效 .bota")
        return blob

    def poll(self):
        qs = urllib.parse.urlencode({
            "runner": "github-actions",
            "host": "GitHub Actions 云端发布",
            "ver": "gha-1",
        })
        data = self.api("GET", "/api/admin/agent/poll?" + qs)
        queue = data.get("queue") if isinstance(data.get("queue"), list) else []
        tasks = data.get("tasks") if isinstance(data.get("tasks"), list) else []
        return queue, tasks

    def report(self, kind: str, item_id: str, status: str, message: str = "", error: str = ""):
        body = {
            "kind": kind,
            "id": item_id,
            "status": status,
            "message": scrub(message, self.cfg)[:500],
            "error": scrub(error, self.cfg)[:500],
        }
        if self.run_url:
            body["runUrl"] = self.run_url
        try:
            self.api("POST", "/api/admin/agent/result", body=body)
        except Exception as e:
            log("回传状态失败 %s/%s -> %s: %s" % (kind, item_id, status, scrub(str(e), self.cfg)))


def handle_approval(client: Client, cfg: dict, item: dict) -> None:
    qid = str(item.get("id") or "")
    app_id = str(item.get("appId") or "")
    if not qid or not app_id:
        return
    log("审核任务 %s：%s / %s" % (qid, item.get("vin") or "", item.get("component") or ""))
    client.report("approval", qid, "processing", message="云端正在生成绑定 VIN 的加密包并上传…")
    empty_roots = ROOT / "empty_pkg_root"
    empty_roots.mkdir(parents=True, exist_ok=True)
    try:
        res = up.approve_application_and_publish(
            cfg["site"], app_id, cfg["pack_data_dir"],
            pkg_roots=[str(empty_roots)], out_dir=cfg["out_dir"],
            token=cfg["update_token"],
            decision_note=str(item.get("note") or "手机云端审核通过"),
        )
        vins = res.get("vins") if isinstance(res, dict) else None
        msg = "已完成审核下发：%s v%s · Seq %s" % (
            item.get("component") or "", item.get("version") or "",
            item.get("seq") if item.get("seq") is not None else "",
        )
        if isinstance(vins, list) and vins:
            msg += " → " + ",".join(str(v) for v in vins)
        client.report("approval", qid, "done", message=msg)
        log("审核下发完成 %s：%s" % (qid, msg))
    except Exception as e:
        err = scrub(str(e), cfg) or "审核下发失败"
        client.report("approval", qid, "failed", error=err)
        log("审核下发失败 %s：%s" % (qid, err))


def validate_release_master(task: dict, blob: bytes, work_dir: Path):
    p = work_dir / ("master_%s.bota" % re.sub(r"[^A-Za-z0-9_.-]", "_", str(task.get("id") or "task")))
    p.write_bytes(blob)
    desc = up.peek_package(p)
    comp = str(task.get("component") or "").strip()
    ver = norm_ver(task.get("version"))
    try:
        seq = int(task.get("seq"))
    except Exception:
        seq = task.get("seq")
    if str(desc.get("name") or "").strip() != comp:
        raise RuntimeError("母包组件不匹配：包内是 %s，任务选择的是 %s" % (desc.get("name"), comp))
    if norm_ver(desc.get("version")) != ver:
        raise RuntimeError("母包版本不匹配：包内是 v%s，任务填写的是 v%s" % (desc.get("version"), task.get("version")))
    if desc.get("seq") != seq:
        raise RuntimeError("母包 Seq 不匹配：包内是 Seq %s，任务填写的是 Seq %s" % (desc.get("seq"), task.get("seq")))
    target_vin = str(task.get("targetVin") or DEFAULT_VIN).strip().upper()
    channel = "beta" if str(task.get("channel") or "").strip().lower() == "beta" else "stable"
    vins = [str(v).strip().upper() for v in (desc.get("vins") or [])]
    if channel == "stable" and target_vin not in vins:
        raise RuntimeError(
            "母包绑定的 VIN 是 %s，不是目标 VIN %s；正式版请上传绑定目标 VIN 的母包，或改选测试版" % (
                ",".join(vins) or "未绑定", target_vin,
            )
        )
    return p, desc, target_vin, channel


def handle_release(client: Client, cfg: dict, task: dict, work_dir: Path) -> None:
    tid = str(task.get("id") or "")
    if not tid:
        return
    channel = "beta" if str(task.get("channel") or "").strip().lower() == "beta" else "stable"
    master_file = str(task.get("masterFile") or "").strip()
    if not master_file:
        msg = "缺少母包：请在手机「发版」页选择 .bota 母包后重新提交发布任务"
        client.report("release", tid, "failed", error=msg)
        log("发布任务缺少母包 %s：%s" % (tid, msg))
        return
    log("发布任务 %s：%s v%s Seq %s（%s）" % (
        tid, task.get("component") or "", task.get("version") or "",
        task.get("seq") if task.get("seq") is not None else "", channel,
    ))
    client.report("release", tid, "processing", message="云端正在下载并校验母包…")
    try:
        blob = client.download_master(master_file)
        p, desc, target_vin, channel = validate_release_master(task, blob, work_dir)
        client.report("release", tid, "processing", message="母包已校验：%s v%s · Seq %s，正在按 VIN 重签并上传…" % (
            desc["name"], desc["version"], desc["seq"]))
        last_pct = [-100]

        def progress(pct, text):
            try:
                pct = max(0, min(100, int(pct)))
            except Exception:
                pct = 0
            if pct >= last_pct[0] + 25 or pct >= 100:
                last_pct[0] = pct
                client.report("release", tid, "processing", message="%d%% · %s" % (pct, str(text or "")[:180]))

        note = str(task.get("note") or "").strip() or (
            "手机云端发布%s · %s v%s · Seq %s" % (
                "测试版" if channel == "beta" else "正式版",
                task.get("component") or "", task.get("version") or "",
                task.get("seq") if task.get("seq") is not None else "",
            )
        )
        if channel == "beta":
            res = up.publish_beta_packages(
                [str(p)], note, cfg["site"], cfg["pack_data_dir"],
                token=cfg["update_token"], cleanup_old=True, out_dir=cfg["out_dir"],
                progress=progress,
            )
        else:
            res = up.publish_packages_with_auto_update(
                [str(p)], note, cfg["site"], cfg["pack_data_dir"],
                token=cfg["update_token"], channel="stable", out_dir=cfg["out_dir"],
                progress=progress,
            )
        vins = res.get("vins") if isinstance(res, dict) else None
        msg = "已发布%s %s v%s · Seq %s" % (
            "测试版" if channel == "beta" else "正式版",
            task.get("component") or "", task.get("version") or "",
            task.get("seq") if task.get("seq") is not None else "",
        )
        if isinstance(vins, list) and vins:
            msg += " → " + ",".join(str(v) for v in vins)
        if channel == "beta" and isinstance(res, dict) and res.get("beta_vins"):
            msg += " · 测试车辆 " + ",".join(str(v) for v in res["beta_vins"])
        auto_n = len(res.get("auto_rebound") or []) if isinstance(res, dict) else 0
        if channel != "beta" and auto_n:
            msg += " · 自动同步 %d 台" % auto_n
        client.report("release", tid, "done", message=msg + " · 云端完成")
        log("发布任务完成 %s：%s" % (tid, msg))
    except Exception as e:
        err = scrub(str(e), cfg) or "云端发布失败"
        client.report("release", tid, "failed", error=err)
        log("发布任务失败 %s：%s" % (tid, err))


def main() -> int:
    cfg = load_config()
    log("云端发布器启动：site=%s python=%s" % (cfg["site"], sys.version.split()[0]))
    Path(cfg["pack_data_dir"]).mkdir(parents=True, exist_ok=True)
    Path(cfg["out_dir"]).mkdir(parents=True, exist_ok=True)
    client = Client(cfg)
    try:
        import toolbox_core as tc
        # 快速确认三条密钥均可加载（云端无工具箱根目录，直接使用 pack_data）
        chk = tc.check_pack_keys(cfg["pack_data_dir"])
        log("密钥自检通过：pack_data=%s check=%s" % (cfg["pack_data_dir"], bool(chk)))
    except Exception as e:
        log("密钥自检失败：%s" % scrub(str(e), cfg))
        return 2

    handled = 0
    with tempfile.TemporaryDirectory(prefix="bimmerlab_gha_") as td:
        work_dir = Path(td)
        for rnd in range(MAX_ROUNDS):
            try:
                queue, tasks = client.poll()
            except Exception as e:
                log("拉取任务失败：%s" % scrub(str(e), cfg))
                return 3
            if not queue and not tasks:
                # Cloudflare KV 是最终一致的：Worker 刚写入任务就触发 dispatch，
                # runner 可能在写入传播到其他边缘节点前完成第一次 poll。
                # 首轮无任务时稍等后继续轮询，避免任务永远留在 pending。
                if handled == 0 and rnd + 1 < EMPTY_WAIT_ROUNDS:
                    log("暂未拉取到任务，等待 KV 同步后重试（%d/%d）" % (rnd + 1, EMPTY_WAIT_ROUNDS))
                    time.sleep(EMPTY_WAIT_SECONDS)
                    continue
                log("没有待处理任务（第 %d 轮）" % (rnd + 1))
                break
            log("第 %d 轮：审核 %d 条，发版 %d 条" % (rnd + 1, len(queue), len(tasks)))
            for item in queue[:MAX_ITEMS]:
                if not isinstance(item, dict):
                    continue
                try:
                    handle_approval(client, cfg, item)
                except Exception as e:
                    log("审核任务异常：%s" % scrub(str(e), cfg))
                    try:
                        client.report("approval", str(item.get("id") or ""), "failed", error=scrub(str(e), cfg))
                    except Exception:
                        pass
                handled += 1
            for task in tasks[:MAX_ITEMS]:
                if not isinstance(task, dict):
                    continue
                try:
                    handle_release(client, cfg, task, work_dir)
                except Exception as e:
                    log("发布任务异常：%s" % scrub(str(e), cfg))
                    try:
                        client.report("release", str(task.get("id") or ""), "failed", error=scrub(str(e), cfg))
                    except Exception:
                        pass
                handled += 1
            if handled >= MAX_ITEMS:
                break
    log("云端发布器结束，共处理 %d 个任务" % handled)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
