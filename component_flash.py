# -*- coding: utf-8 -*-
"""组件包 (.bota) 的 /api/secure 刷写流程（共享给技师工具箱与客户刷写端）。

这里不读取 secret.key、不加载签名私钥，也不依赖 toolbox_core；
刷写对象是已经由技师电脑签名并绑定 VIN 的 .bota。
"""
from __future__ import annotations

import hashlib
import time

_ACTIVE_CORE = None


def bind_core(core_mod):
    global _ACTIVE_CORE
    _ACTIVE_CORE = core_mod
    return core_mod


def flasher_core():
    global _ACTIVE_CORE
    if _ACTIVE_CORE is None:
        import oneclick_core
        _ACTIVE_CORE = oneclick_core
    return _ACTIVE_CORE


def _fmt_size(n) -> str:
    n = int(n or 0)
    if n < 1024:
        return "%d B" % n
    if n < 1024 * 1024:
        return "%.1f KB" % (n / 1024.0)
    return "%.2f MB" % (n / 1024.0 / 1024.0)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def wait_component_install(client, seq, name, version, timeout=150, progress_cb=None):
    t0 = time.time()
    saw_installing = False
    last = None
    while time.time() - t0 < timeout:
        try:
            st = client.status(timeout=4)
        except Exception:
            time.sleep(0.5)
            continue
        last = st
        state = str(st.get("state", "")).lower()
        nm = str(st.get("name", ""))
        ver = str(st.get("version", ""))
        try:
            sq = int(st.get("seq") or 0)
        except Exception:
            sq = 0
        msg = str(st.get("msg", ""))
        if state == "installing":
            saw_installing = True
        if state == "done" and sq == int(seq) and nm == name and ver == version:
            # 刚 apply 完时状态可能还是上一次的 done；至少看到 installing 或过了缓冲时间才认
            if saw_installing or (time.time() - t0) > 3.0:
                return st, saw_installing
        if state == "error" or ("失败" in msg) or ("回滚" in msg and state != "installing"):
            raise Exception(msg or "车机安装失败，已自动回滚")
        if progress_cb:
            pct = 66 + min(26, int((time.time() - t0) / max(1, timeout) * 26))
            progress_cb(pct, "正在安装并执行自检，请勿断电…")
        time.sleep(0.4)
    tail = str(last.get("msg", "")) if last else ""
    raise Exception("等待安装完成超时（%ss）：%s" % (timeout, tail or "车机未返回完成状态"))


def flash_channel_package(flasher, blob: bytes, pkg: dict, progress_cb=None, on_progress_text=None):
    """把已签名并绑定 VIN 的 1.5.6 完整通道 .bota 刷入车机（走已有加密 OTA 入口 /api/secure）。

    刷入后调用 OneClickFlasher._verify_and_bind 完成 /api/vinbind 绑定及 require_enc / bota_crypt 复核。
    不重启主机（由最后一步组件包按复选框决定）。
    """
    core = flasher_core()
    info = flasher.info
    if not flasher.ssh or not info:
        raise core.FlashError("请先连接车机")
    vin = core.clean_vin(info.vin or (pkg.get("vins") or [""])[0])
    if not vin:
        raise core.FlashError("车机没有返回 VIN，无法确认车辆身份")
    if info.mode != "ota" or not info.has_secure_endpoint:
        raise core.FlashError(
            "当前车辆没有可用的加密 OTA 入口（/api/secure 不可用），无法远程写入 1.5.6 完整通道。\n"
            "需要技师先现场开通基础 OTA 通道后再使用客户刷写包。")

    def prog(p, text=""):
        if progress_cb:
            progress_cb(p, text)

    flasher._open_record(vin)
    try:
        flasher.log("=" * 56)
        flasher.log("开始刷入 1.5.6 完整通道：%s %s（Seq %s），目标车机=%s，VIN=%s" % (
            pkg.get("name"), pkg.get("version"), pkg.get("seq"), info.ip, vin))
        prog(8, "检查车机 OTA 服务…")
        client, st = flasher._ensure_ota_client()
        flasher.ota = client
        flasher._merge_status(info, st)
        if str(st.get("state", "")).lower() == "installing":
            raise core.FlashError("车机正在安装其他包，请等待车机安装完成后再试")

        prog(20, "上传 1.5.6 通道包并等待车机验签…")
        blob_len = len(blob)
        flasher.log("上传 1.5.6 通道包（%s，SHA256 %s…）到车机 6200 端口…" % (
            _fmt_size(blob_len), _sha256_hex(blob)[:16]))
        up = client.secure_upload(blob, timeout=180)
        if not isinstance(up, dict):
            up = {}
        up_name = str(up.get("name") or pkg.get("name") or "")
        up_ver = str(up.get("version") or pkg.get("version") or "")
        try:
            up_seq = int(up.get("seq"))
        except Exception:
            up_seq = int(pkg.get("seq") or 0)
        flasher.log("车机验签成功：%s v%s（Seq %s，%s 个文件，%s 字节）" % (
            up_name, up_ver, up_seq, up.get("files") or pkg.get("files") or "?",
            up.get("bytes") or blob_len))
        if up_name != str(pkg.get("name")) or up_ver != str(pkg.get("version")) \
                or up_seq != int(pkg.get("seq") or 0):
            raise core.FlashError("车机返回的通道包信息与预期不一致：%s %s Seq %s（预期 %s %s Seq %s）" % (
                up_name, up_ver, up_seq, pkg.get("name"), pkg.get("version"), pkg.get("seq")))

        prog(42, "提交通道安装清单…")
        client.commit(timeout=30)
        prog(50, "下发通道安装指令（写入过程中请勿断电）…")
        client.apply(timeout=15)
        time.sleep(0.6)
        prog(58, "正在安装 1.5.6 完整通道并执行自检…")

        def inner_prog(p, text=""):
            if on_progress_text:
                on_progress_text(p, text)

        try:
            st2, _saw = wait_component_install(client, up_seq, up_name, up_ver, timeout=180,
                                                progress_cb=lambda p, t="": prog(p, t))
        except Exception as e:
            try:
                logtxt = client.get_log_text()
                if logtxt:
                    tail = "\n".join(logtxt.strip().splitlines()[-25:])
                    flasher.log("车机安装日志（末尾）：\n" + tail)
            except Exception:
                pass
            raise core.FlashError("1.5.6 完整通道安装失败：%s" % e)
        flasher.log("车机返回通道安装成功：%s v%s Seq %s" % (
            st2.get("name"), st2.get("version"), st2.get("seq")))

        prog(86, "复核 1.5.6 通道与 VIN 绑定…")
        flasher._verify_and_bind(vin, up_seq, client)
        flasher._merge_status(info, st2)
        prog(100, "1.5.6 完整通道刷入完成")
        summary = "1.5.6 完整通道刷入成功：%s %s（Seq %d），VIN=%s 已绑定" % (
            up_name, up_ver, up_seq, vin)
        flasher.log("通道流程完成：" + summary)
        return core.FlashResult(
            ok=True, vin=vin, target_seq=up_seq, mode="ota", package_path="",
            package_sha256=_sha256_hex(blob), record_dir=str(flasher.record_dir or ""),
            log_path=str(flasher.last_log_path or ""), reboot_requested=False, summary=summary,
            details={"name": up_name, "version": up_ver, "source": "channel"})
    finally:
        try:
            flasher._close_record()
        except Exception:
            pass


def flash_component_package(flasher, blob: bytes, pkg: dict, auto_reboot=True, progress_cb=None, on_progress_text=None):
    """把加密签名的 .bota 通过车机 OTA 接口刷入。

    flasher: 已 connect_and_probe 成功的 OneClickFlasher
    blob: .bota 文件字节；pkg: 包含 name/version/seq/vins 等信息的字典
    """
    core = flasher_core()
    info = flasher.info
    if not flasher.ssh or not info:
        raise core.FlashError("请先连接车机")
    vin = core.clean_vin(info.vin or (pkg.get("vins") or [""])[0])
    if not vin:
        raise core.FlashError("车机没有返回 VIN，无法确认车辆身份")

    def prog(p, text=""):
        if progress_cb:
            progress_cb(p, text)

    flasher._open_record(vin)
    try:
        flasher.log("=" * 56)
        flasher.log("开始刷入组件包：%s %s（Seq %s），目标车机=%s，VIN=%s" % (
            pkg.get("name"), pkg.get("version"), pkg.get("seq"), info.ip, vin))
        if info.mode != "ota" or not info.has_secure_endpoint:
            raise core.FlashError(
                "车机当前没有可用的 1.5.6 加密 OTA 通道（/api/secure 不可用），无法刷入组件包。\n"
                "请联系技师先升级 1.5.6 完整通道。")
        prog(8, "检查车机 OTA 服务…")
        client, st = flasher._ensure_ota_client()
        flasher.ota = client
        flasher._merge_status(info, st)
        state = str(st.get("state", "")).lower()
        if state == "installing":
            raise core.FlashError("车机正在安装其他包，请等待车机安装完成后再试")

        prog(22, "上传签名包并等待车机验签…")
        blob_len = len(blob)
        flasher.log("上传 .bota（%s，SHA256 %s…）到车机 6200 端口…" % (_fmt_size(blob_len), _sha256_hex(blob)[:16]))
        up = client.secure_upload(blob, timeout=180)
        if not isinstance(up, dict):
            up = {}
        up_name = str(up.get("name") or "")
        up_ver = str(up.get("version") or "")
        try:
            up_seq = int(up.get("seq"))
        except Exception:
            up_seq = int(pkg.get("seq") or 0)
        flasher.log("车机验签成功：%s v%s（Seq %s，%s 个文件，%s 字节）" % (
            up_name or pkg.get("name"), up_ver or pkg.get("version"), up_seq,
            up.get("files") or pkg.get("files") or "?", up.get("bytes") or blob_len))
        if up_name and up_name != pkg.get("name"):
            raise core.FlashError("车机返回的组件名与包不一致：%s ≠ %s" % (up_name, pkg.get("name")))
        if up_ver and up_ver != str(pkg.get("version")):
            raise core.FlashError("车机返回的版本与包不一致：%s ≠ %s" % (up_ver, pkg.get("version")))
        name, version, seq = up_name or str(pkg.get("name")), up_ver or str(pkg.get("version")), up_seq

        prog(42, "提交安装清单…")
        client.commit(timeout=30)
        prog(52, "下发安装指令（写入过程中请勿断电）…")
        client.apply(timeout=15)
        time.sleep(0.6)
        prog(62, "正在安装并执行自检，请勿断电…")

        def inner_prog(p, text=""):
            if on_progress_text:
                on_progress_text(p, text)

        try:
            st2, saw = wait_component_install(client, seq, name, version, timeout=150,
                                              progress_cb=lambda p, t="": prog(p, t))
        except Exception as e:
            try:
                logtxt = client.get_log_text()
                if logtxt:
                    tail = "\n".join(logtxt.strip().splitlines()[-25:])
                    flasher.log("车机安装日志（末尾）：\n" + tail)
            except Exception:
                pass
            raise core.FlashError("安装失败：%s" % e)
        flasher.log("车机返回安装成功：%s v%s Seq %s（state=%s）" % (
            st2.get("name"), st2.get("version"), st2.get("seq"), st2.get("state")))
        flasher._merge_status(info, st2)
        if info.installed_name == name and info.installed_version == version:
            info.installed_seq = seq
            info.sign_ready = True

        prog(92, "复核安装结果…")
        reboot_requested = False
        if auto_reboot:
            reboot_requested = flasher._request_reboot(client)
        summary = "刷入成功：%s %s（Seq %d），VIN=%s%s" % (
            name, version, seq, vin, "，已下发重启" if reboot_requested else "")
        prog(100, "刷入完成")
        flasher.log("刷机流程完成：" + summary)
        return core.FlashResult(
            ok=True, vin=vin, target_seq=seq, mode="ota", package_path="", package_sha256=_sha256_hex(blob),
            record_dir=str(flasher.record_dir or ""), log_path=str(flasher.last_log_path or ""),
            reboot_requested=reboot_requested, summary=summary,
            details={"name": name, "version": version, "source": pkg.get("source", "bota")})
    finally:
        try:
            flasher._close_record()
        except Exception:
            pass