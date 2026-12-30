# -*- coding: utf-8 -*-
"""BimmerLab 工具箱管理员直刷核心。

管理员直刷的边界：
  * 管理员密码只保存为 PBKDF2-HMAC-SHA256 盐值哈希，写在工具箱 config.json；
  * 管理员解锁后，组件包通过已连接的 SSH 直接上传到 /var/ota/pkg/staged，
    再调用车机自带的 /var/ota/install.sh apply 安装；
  * 绕过 /api/secure、bota_crypt 验签、VIN 绑定检查和 .bota 外层 VIN 限制；
  * 跨 VIN 的 .bota 仍需本机持有对应 AES 密钥（共享 secret.key 或 vin_keys.json
    中该 VIN 的独立密钥）才能解出明文；没有密钥时明确报错，不做猜测。
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import io
import json
import os
import posixpath
import re
import secrets
import shlex
from pathlib import Path

ADMIN_ITER = 160000
ADMIN_MIN_PASSWORD_LEN = 4


class AdminFlashError(Exception):
    pass


# ---------------------------------------------------------------------------
# 管理员密码
# ---------------------------------------------------------------------------
def make_admin_password_fields(password: str) -> dict:
    pwd = str(password or "")
    if len(pwd) < ADMIN_MIN_PASSWORD_LEN:
        raise AdminFlashError("管理员密码至少 %d 位" % ADMIN_MIN_PASSWORD_LEN)
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256", pwd.encode("utf-8"), bytes.fromhex(salt), ADMIN_ITER)
    return {
        "admin_pwd_salt": salt,
        "admin_pwd_hash": dk.hex(),
        "admin_pwd_iter": ADMIN_ITER,
    }


def admin_password_configured(cfg: dict) -> bool:
    if not isinstance(cfg, dict):
        return False
    return bool(cfg.get("admin_pwd_salt") and cfg.get("admin_pwd_hash"))


def verify_admin_password(cfg: dict, password: str) -> bool:
    if not admin_password_configured(cfg):
        return False
    try:
        salt = bytes.fromhex(str(cfg.get("admin_pwd_salt")))
        expect = bytes.fromhex(str(cfg.get("admin_pwd_hash")))
        iters = int(cfg.get("admin_pwd_iter") or ADMIN_ITER)
        got = hashlib.pbkdf2_hmac(
            "sha256", str(password or "").encode("utf-8"), salt, iters)
        return hmac.compare_digest(got, expect)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 包读取 / 解密
# ---------------------------------------------------------------------------
def _bp():
    import bota_pack
    return bota_pack


def _pack_call(fn, *args, **kwargs):
    bp = _bp()
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            return fn(*args, **kwargs)
    except SystemExit:
        lines = [x.strip() for x in buf.getvalue().splitlines() if x.strip()]
        msg = lines[-1] if lines else "组件包格式无效"
        if msg.startswith("ERROR:"):
            msg = msg[6:].strip()
        raise AdminFlashError(msg)
    except AdminFlashError:
        raise
    except Exception as e:
        raise AdminFlashError(str(e))


def _normalize_key(raw):
    if isinstance(raw, (bytes, bytearray)):
        b = bytes(raw)
        if len(b) == 32:
            return b
        try:
            raw = b.decode("ascii")
        except Exception:
            return None
    txt = "".join(str(raw or "").split())
    if len(txt) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", txt):
        return bytes.fromhex(txt)
    return None


def _load_vin_keys(pack_data_dir) -> dict:
    p = Path(pack_data_dir) / "vin_keys.json"
    if not p.exists():
        return {}
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}
    keys = obj.get("keys") if isinstance(obj, dict) else None
    if not isinstance(keys, dict):
        return {}
    out = {}
    for vin, val in keys.items():
        k = _normalize_key(val)
        if k is not None:
            out[str(vin).strip().upper()] = k
    return out


def _candidate_keys(pack_data_dir, outer_fields):
    bp = _bp()
    keys = []
    seen = set()

    def add(label, raw):
        k = _normalize_key(raw)
        if k is None or k in seen:
            return
        seen.add(k)
        keys.append((label, k))

    vin_keys = _load_vin_keys(pack_data_dir)
    vins_meta = []
    try:
        raw_vin = str((outer_fields or {}).get("vin", "") or "")
        for x in re.split(r"[,，;；\s]+", raw_vin):
            x = x.strip().upper()
            if x:
                vins_meta.append(x)
    except Exception:
        pass
    for vin in vins_meta:
        if vin in vin_keys:
            add("独立(%s)" % vin, vin_keys[vin])
    shared = Path(pack_data_dir) / "secret.key"
    if shared.exists():
        try:
            add("共享", _pack_call(bp.read_key, str(shared)))
        except Exception:
            pass
    for vin, k in vin_keys.items():
        add("独立(%s)" % vin, k)
    return keys


def _read_bota_plain(path: Path, pack_data_dir):
    bp = _bp()
    try:
        blob = path.read_bytes()
    except OSError as e:
        raise AdminFlashError("读取 .bota 失败：%s" % e)
    outer = _pack_call(bp.parse_outer, blob)
    fields = outer.get("fields") or {}
    candidates = _candidate_keys(pack_data_dir, fields)
    if not candidates:
        raise AdminFlashError("本机没有可用的解密密钥（缺少 secret.key / vin_keys.json）")
    try:
        aes_cls = bp.load_aead()
    except SystemExit as e:
        raise AdminFlashError("缺少 cryptography 依赖：%s" % e)
    plain = None
    used = ""
    for label, key in candidates:
        try:
            plain = aes_cls(key).decrypt(outer["nonce"], outer["ct"], outer["aad"])
            used = label
            break
        except Exception:
            continue
    if plain is None:
        raise AdminFlashError(
            "无法解密这个 .bota：本机没有对应的加密密钥。\n"
            "跨 VIN 包需要共享 secret.key，或打包时该 VIN 的独立密钥在 vin_keys.json 中。")
    try:
        files, order, vins = _pack_call(bp.parse_payload, plain)
        meta, ordered, total = _pack_call(bp.parse_and_validate_manifest, files)
    except AdminFlashError:
        raise
    # 管理员模式不校验签名、不校验外层 VIN；以包内 manifest 为准。
    return {
        "files": files,
        "meta": meta,
        "ordered": ordered,
        "vins": list(vins or []),
        "source_kind": "bota",
        "used_key": used,
        "outer_fields": {
            "name": fields.get("name", ""),
            "version": fields.get("version", ""),
            "seq": fields.get("seq", ""),
            "vin": fields.get("vin", ""),
            "signed": bool(fields.get("sigalg") == bp.SIGN_ALG and fields.get("sig")),
        },
        "total": total,
        "source_size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
    }


def admin_load_source(source_path, pack_data_dir) -> dict:
    """读取组件来源（.bota / zip / 文件夹），返回可直装的明文文件清单。

    管理员模式：.bota 只做 AES 解密和清单结构校验，忽略签名与 VIN；
    原始文件夹 / zip 直接解析 manifest。失败抛 AdminFlashError。
    """
    bp = _bp()
    p = Path(str(source_path))
    if not p.exists():
        raise AdminFlashError("刷入包不存在：%s" % p)
    if p.is_file() and p.suffix.lower() == ".bota":
        loaded = _read_bota_plain(p, pack_data_dir)
        # 确保 meta seq 可转 int
        try:
            int(str(loaded["meta"]["seq"]))
        except Exception:
            raise AdminFlashError("manifest 中 seq 非法：%r" % loaded["meta"].get("seq"))
        return loaded
    if p.is_dir() or (p.is_file() and p.suffix.lower() == ".zip"):
        files = _pack_call(bp.load_input, str(p))
        meta, ordered, total = _pack_call(bp.parse_and_validate_manifest, files)
        try:
            int(str(meta["seq"]))
        except Exception:
            raise AdminFlashError("manifest 中 seq 非法：%r" % meta.get("seq"))
        data = p.read_bytes() if p.is_file() else b""
        return {
            "files": files,
            "meta": meta,
            "ordered": ordered,
            "vins": [],
            "source_kind": "folder" if p.is_dir() else "zip",
            "used_key": "",
            "outer_fields": {},
            "total": total,
            "source_size": len(data) if p.is_file() else total,
            "sha256": hashlib.sha256(data).hexdigest() if data else "",
        }
    raise AdminFlashError("不支持的刷入内容：%s\n请选择 .bota、zip 或组件包文件夹" % p.name)


def admin_inspect_source(source_path, pack_data_dir) -> dict:
    """管理员模式下的包信息读取（忽略签名与 VIN 校验）。"""
    loaded = admin_load_source(source_path, pack_data_dir)
    meta = loaded["meta"]
    return {
        "name": meta["name"],
        "version": meta["version"],
        "seq": str(meta["seq"]),
        "vins": list(loaded["vins"]),
        "files": len(loaded["files"]),
        "size": loaded["source_size"],
        "sha256": loaded["sha256"],
        "source": loaded["source_kind"],
        "used_key": loaded["used_key"],
        "signed": bool((loaded.get("outer_fields") or {}).get("signed")),
    }


# ---------------------------------------------------------------------------
# SSH 直装
# ---------------------------------------------------------------------------
def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def admin_flash_package(flasher, source_path, pack_data_dir, vin="",
                        auto_reboot=True, progress_cb=None):
    """管理员直刷：SSH 上传明文到 /var/ota/pkg/staged，再执行 install.sh apply。

    不经过 /api/secure、bota_crypt 验签或 VIN 绑定校验。
    """
    import oneclick_core as oc
    ssh = getattr(flasher, "ssh", None)
    info = getattr(flasher, "info", None)
    if not ssh or not info:
        raise oc.FlashError("请先连接车机")

    def prog(p, text=""):
        if progress_cb:
            progress_cb(p, text)

    vin_clean = oc.clean_vin(vin or getattr(info, "vin", "") or "")
    display_vin = vin_clean or (getattr(info, "vin", "") or "未知VIN")
    record_vin = vin_clean or "ADMIN"
    flasher._open_record(record_vin)
    tmp_dir = ""
    moved = False
    try:
        flasher.log("=" * 56)
        flasher.log("管理员直刷：忽略加密与 VIN 绑定，通过 SSH 直接安装到车机")
        try:
            is_root, root_detail, root_fallback = oc.check_ssh_root(ssh, timeout=8)
            if not is_root:
                raise oc.FlashError("SSH 已不是 root 权限，无法管理员直刷（%s）" % str(root_detail)[:160])
            if root_fallback:
                flasher.log("root 权限复核：%s" % root_detail)
        except oc.FlashError:
            raise
        except Exception as e:
            raise oc.FlashError("SSH 连接异常：%s" % e)

        prog(8, "读取并准备管理员刷入包…")
        loaded = admin_load_source(source_path, pack_data_dir)
        files = loaded["files"]
        meta = loaded["meta"]
        name = str(meta["name"])
        version = str(meta["version"])
        seq = int(str(meta["seq"]))
        ordered = list(loaded["ordered"])
        extra_names = [n for n in files.keys() if n not in ordered]
        upload_names = ordered + extra_names
        upload_total = sum(len(files.get(n, b"")) for n in upload_names)
        flasher.log("管理员刷入包：%s v%s（Seq %d，%d 个文件，明文约 %s）" % (
            name, version, seq, len(upload_names), _fmt_size(upload_total)))
        if loaded["source_kind"] == "bota":
            flasher.log("来源：%s；解密密钥：%s；已忽略签名与 VIN 绑定校验（包 VIN：%s）" % (
                os.path.basename(str(source_path)), loaded["used_key"] or "-",
                "、".join(loaded["vins"]) or "无"))
        else:
            flasher.log("来源：%s（未加密组件包，直接明文直装）" % os.path.basename(str(source_path)))

        rc, out, err = ssh.run(
            "if [ -f /var/ota/install.sh ]; then echo HAS=1; else echo HAS=0; fi; "
            "if [ -f /var/ota/state/installing ]; then echo INST=1; else echo INST=0; fi",
            timeout=12)
        if rc != 0:
            raise oc.FlashError("读取车机安装器状态失败：%s" % ((err or out).strip()[:200] or ("rc=%s" % rc)))
        m_has = re.search(r"(?m)^HAS=(\d)", out or "")
        m_inst = re.search(r"(?m)^INST=(\d)", out or "")
        stat = ""
        try:
            stat = (ssh.read_text("/var/ota/state/status", timeout=10) or "").strip().lower()
        except Exception:
            stat = ""
        if not m_has or m_has.group(1) != "1":
            raise oc.FlashError(
                "车机缺少 /var/ota/install.sh（1.5.6 OTA 安装器）。\n"
                "请先用标准模式刷入 1.5.6 完整通道，再使用管理员直刷。")
        if (m_inst and m_inst.group(1) == "1") or stat == "installing":
            raise oc.FlashError("车机正在安装其他包，请等待车机安装完成后再试")

        token = secrets.token_hex(5)
        tmp_dir = "/var/ota/pkg/.admin_stage_%s" % token
        prog(15, "清理临时目录并上传明文文件…")
        rc, o, e = ssh.run("rm -rf %s; mkdir -p %s" % (shlex.quote(tmp_dir), shlex.quote(tmp_dir)), timeout=20)
        if rc != 0:
            raise oc.FlashError("创建管理员暂存目录失败：%s" % ((e or o).strip()[:200] or ("rc=%s" % rc)))

        done_bytes = 0
        for idx, fn in enumerate(upload_names, 1):
            data = files.get(fn)
            if data is None:
                raise oc.FlashError("包内缺少文件：%s" % fn)
            ssh.upload(posixpath.join(tmp_dir, fn), data, mode="644", timeout=180)
            done_bytes += len(data)
            if idx % 4 == 0 or idx == len(upload_names):
                flasher.log("  已上传 %d/%d 个文件" % (idx, len(upload_names)))
            pct = 15 + int(done_bytes / max(1, upload_total) * 40)
            prog(pct, "上传明文文件 %d/%d…" % (idx, len(upload_names)))

        meta_txt = (
            "kind=package\n"
            "name=%s\n"
            "version=%s\n"
            "seq=%d\n"
            "files=%d\n"
            "bytes=%d\n"
        ) % (name, version, seq, len(upload_names), upload_total)
        ssh.upload(posixpath.join(tmp_dir, "meta"), meta_txt.encode("utf-8"), mode="644", timeout=30)
        prog(58, "切换到车机待安装目录…")
        rc, o, e = ssh.run(
            "rm -rf /var/ota/pkg/staged && mv %s /var/ota/pkg/staged && echo __MOVED=1"
            % shlex.quote(tmp_dir), timeout=30)
        if "__MOVED=1" not in (o or ""):
            raise oc.FlashError("准备车机待安装目录失败：%s" % ((e or o).strip()[:200] or ("rc=%s" % rc)))
        moved = True

        prog(64, "正在执行 install.sh apply（管理员直装）…")
        cmd = "/bin/ksh /var/ota/install.sh apply 2>&1; echo __ADMIN_RC=$?"
        rc, out, err = ssh.run(cmd, timeout=240)
        m_rc = re.search(r"__ADMIN_RC=(\d+)", out or "")
        apply_rc = int(m_rc.group(1)) if m_rc else rc
        combined = ((out or "") + "\n" + (err or "")).strip()

        def _rtext(rel):
            try:
                return (ssh.read_text("/var/ota/state/" + rel, timeout=12) or "").strip()
            except Exception:
                return ""

        cur_status = _rtext("status")
        msg = _rtext("msg")
        installed_name = _rtext("installed.name")
        installed_ver = _rtext("installed.version")
        installed_seq = _rtext("installed.seq")
        if apply_rc != 0 or cur_status.lower() != "done" or installed_name != name \
                or installed_ver != version or installed_seq != str(seq):
            log_txt = ""
            try:
                log_txt = ssh.read_text("/var/ota/state/install.log", timeout=12)
            except Exception:
                pass
            tail = "\n".join(log_txt.strip().splitlines()[-12:]) if log_txt else ""
            detail = msg or combined
            if tail:
                detail = (detail + "\n\n安装日志末尾：\n" + tail).strip()
            raise oc.FlashError(
                "管理员直刷安装失败（apply rc=%s，状态=%s，已装=%s %s Seq %s）。\n%s"
                % (apply_rc, cur_status or "未知", installed_name or "-", installed_ver or "-",
                   installed_seq or "-", detail or "车机未返回错误信息"))
        flasher.log("管理员直刷安装完成：%s v%s（Seq %s），状态 %s" % (
            installed_name, installed_ver, installed_seq, cur_status))
        if getattr(flasher, "info", None) is not None:
            flasher.info.installed_name = installed_name
            flasher.info.installed_version = installed_ver
            try:
                flasher.info.installed_seq = int(installed_seq)
            except Exception:
                flasher.info.installed_seq = seq

        prog(88, "管理员直刷完成，准备收尾…")
        reboot_requested = False
        if auto_reboot:
            try:
                client, _st = flasher._ensure_ota_client()
                flasher.ota = client
                reboot_requested = flasher._request_reboot(client)
            except Exception as e:
                flasher.log("自动重启未下发（不影响安装，可手动重启主机）：%s" % e)

        summary = "管理员直刷成功：%s %s（Seq %d），VIN=%s（已忽略加密与 VIN 绑定）%s" % (
            name, version, seq, display_vin, "，已下发重启" if reboot_requested else "")
        prog(100, "刷入完成")
        flasher.log("管理员直刷流程完成：" + summary)
        return oc.FlashResult(
            ok=True, vin=display_vin, target_seq=seq, mode="ssh-admin",
            package_path="", package_sha256=loaded.get("sha256", ""),
            record_dir=str(flasher.record_dir or ""), log_path=str(flasher.last_log_path or ""),
            reboot_requested=reboot_requested, summary=summary,
            details={"name": name, "version": version,
                     "source": "admin:" + loaded.get("source_kind", "")})
    finally:
        if tmp_dir and not moved:
            try:
                ssh.run("rm -rf %s" % shlex.quote(tmp_dir), timeout=10)
            except Exception:
                pass
        try:
            flasher._close_record()
        except Exception:
            pass


def _fmt_size(n) -> str:
    n = int(n or 0)
    if n < 1024:
        return "%d B" % n
    if n < 1024 * 1024:
        return "%.1f KB" % (n / 1024.0)
    return "%.2f MB" % (n / 1024.0 / 1024.0)