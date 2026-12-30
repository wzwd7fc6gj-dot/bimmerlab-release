# -*- coding: utf-8 -*-
"""
BimmerLab 工具箱 · 内核适配层
把已有的 OneClick（本地 OTA）、Packer（加密打包）、SignServer（授权服务）内核
接到同一份路径与数据上，供 toolbox_app.pyw 调用。
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

APP_NAME = "BimmerLab 工具箱"
APP_VERSION = "2.17"
SERVICE_HOST = "0.0.0.0"
SERVICE_PORT = 8787
MAX_FILES_SIZE = 30 * 1024 * 1024
VIN_KEYS_FILENAME = "vin_keys.json"


class ToolboxError(Exception):
    pass


# ---------------------------------------------------------------------------
# 本车独立密钥库（首次部署素车时使用；按 VIN 存于技师数据目录 data\vin_keys.json）
# 仅保存 AES 内容密钥（每车随机 32 字节），签名私钥不在此文件中。
# ---------------------------------------------------------------------------
def _vin_keys_path(pack_data_dir) -> Path:
    return Path(str(pack_data_dir)) / VIN_KEYS_FILENAME


def _key_bytes_from_any(v):
    if isinstance(v, (bytes, bytearray)):
        return bytes(v) if len(v) == 32 else None
    s = "".join(str(v or "").split())
    if len(s) == 64 and re.match(r"^[0-9a-fA-F]{64}$", s):
        return bytes.fromhex(s)
    return None


def load_vin_keys(pack_data_dir) -> dict:
    """读取 data/vin_keys.json：{VIN: 32字节key}；不存在返回 {}；损坏抛 ToolboxError。"""
    p = _vin_keys_path(pack_data_dir)
    if not p.is_file():
        return {}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("keys"), dict):
            raise ValueError("缺少 keys 字段")
        out = {}
        for vin, hexv in raw["keys"].items():
            kb = _key_bytes_from_any(hexv)
            if kb is None:
                raise ValueError("VIN %s 的密钥格式非法" % vin)
            out[str(vin).strip().upper()] = kb
        return out
    except Exception as e:
        raise ToolboxError(
            "读取本车独立密钥库失败：%s\n文件：%s\n请检查或从备份恢复 %s（丢失后该车需要重新首次部署）。" % (
                e, p, VIN_KEYS_FILENAME))


def _save_vin_keys(pack_data_dir, keys: dict) -> None:
    p = _vin_keys_path(pack_data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "schema": 1,
        "note": "BimmerLab 每车独立 AES 密钥（首次部署素车时使用）。只保存内容密钥，不含签名私钥。",
        "keys": {str(k).strip().upper(): bytes(v).hex() for k, v in sorted(keys.items())},
    }
    tmp = str(p) + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, str(p))


def get_vin_key(pack_data_dir, vin):
    """取某 VIN 的独立密钥（32 字节）；没有返回 None。"""
    vin = str(vin or "").strip().upper()
    if not vin:
        return None
    return load_vin_keys(pack_data_dir).get(vin)


def ensure_vin_key(pack_data_dir, vin) -> bytes:
    """取某 VIN 的独立密钥；没有则生成 32 字节随机密钥并写入 vin_keys.json。"""
    vin = str(vin or "").strip().upper()
    if not vin:
        raise ToolboxError("VIN 为空，无法生成/读取本车独立密钥")
    keys = load_vin_keys(pack_data_dir)
    if vin in keys:
        return keys[vin]
    kb = secrets.token_bytes(32)
    keys[vin] = kb
    _save_vin_keys(pack_data_dir, keys)
    return kb


# ---------------------------------------------------------------------------
# 路径解析：exe 放在 ...\BimmerLab-OTA\BimmerLab-Toolbox\ 下，自动找同级目录
# ---------------------------------------------------------------------------
def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _looks_like_root(p: Path) -> bool:
    try:
        return (p / "777").is_dir() and (
            (p / "BimmerLab-OTA打包工具").is_dir() or (p / "BimmerLab-OTA-OneClick-src").is_dir())
    except Exception:
        return False


def find_root() -> Path:
    env = os.environ.get("BIMMERLAB_OTA_ROOT", "").strip()
    if env and _looks_like_root(Path(env)):
        return Path(env).resolve()
    here = app_dir()
    cands = [here.parent, here, here.parent.parent, here.parent.parent.parent]
    for c in cands:
        if _looks_like_root(c):
            return c.resolve()
    # 从配置读取
    cfg = _read_raw_config()
    if cfg.get("root"):
        rp = Path(cfg["root"])
        if _looks_like_root(rp):
            return rp.resolve()
    raise ToolboxError(
        "找不到 BimmerLab-OTA 数据目录。\n"
        "请把本程序放在 组件\\BimmerLab-OTA\\BimmerLab-Toolbox\\ 文件夹里运行，\n"
        "或在同目录 config.json 里填写 \"root\": \"...\\组件\\BimmerLab-OTA\"。")


def _read_raw_config() -> dict:
    p = app_dir() / "config.json"
    if p.exists():
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    return {}


def get_paths(create: bool = True) -> dict:
    root = find_root()
    cfg = _read_raw_config()
    pack_dir = Path(cfg.get("pack_data_dir") or (root / "BimmerLab-OTA打包工具" / "data"))
    sign_dir = Path(cfg.get("sign_dir") or (root / "777" / "BimmerLab-OTA-开授权"))
    ota_data = Path(cfg.get("ota_data_dir") or (root / "777" / "BimmerLab-OTA-本地" / "data"))
    p = {
        "root": root,
        "app_dir": app_dir(),
        "pack_data_dir": pack_dir,
        "sign_dir": sign_dir,
        "sign_data_dir": Path(cfg.get("sign_data_dir") or (sign_dir / "data")),
        "clients_json": Path(cfg.get("clients_json") or (sign_dir / "clients.json")),
        "sign_log": Path(cfg.get("sign_log") or (sign_dir / "sign_server.log")),
        "ota_data_dir": ota_data,
        "host": str(cfg.get("host") or SERVICE_HOST),
        "port": int(cfg.get("port") or SERVICE_PORT),
    }
    if create:
        for k in ("pack_data_dir", "sign_dir", "sign_data_dir", "ota_data_dir"):
            try:
                p[k].mkdir(parents=True, exist_ok=True)
            except Exception:
                pass
    return p


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def fmt_size(n) -> str:
    n = int(n or 0)
    if n < 1024:
        return "%d B" % n
    if n < 1024 * 1024:
        return "%.1f KB" % (n / 1024.0)
    return "%.2f MB" % (n / 1024.0 / 1024.0)


def lan_ip() -> str:
    try:
        s = __import__("socket").socket(__import__("socket").AF_INET, __import__("socket").SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return ""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _now_local():
    return _dt.datetime.now().astimezone()


def _iso(dt):
    return dt.isoformat(timespec="seconds")


def key_fingerprint(path) -> str:
    raw = Path(path).read_bytes()
    if len(raw) == 32:
        key = raw
    else:
        txt = "".join(raw.decode("ascii", "ignore").split())
        if len(txt) != 64:
            raise ToolboxError("secret.key 格式不对（应为 64 位十六进制）")
        try:
            key = bytes.fromhex(txt)
        except Exception:
            raise ToolboxError("secret.key 格式不对（应为 64 位十六进制）")
    return hashlib.sha256(key).hexdigest()[:8]


# ---------------------------------------------------------------------------
# 加密打包（内核来自 Packer v2.2 / bota_pack.py）
# ---------------------------------------------------------------------------
def _import_pack():
    import bota_pack
    return bota_pack


def check_pack_keys(pack_data_dir) -> dict:
    d = Path(pack_data_dir)
    bp = _import_pack()
    keyp = d / "secret.key"
    priv = d / "sign_private.pem"
    pub = d / "sign_public.pem"
    for f in (keyp, priv, pub):
        if not f.exists():
            raise ToolboxError("缺少密钥文件：%s" % f)
    fp = key_fingerprint(keyp)
    bp.load_sign_private(str(priv))
    bp.load_sign_public(str(pub))
    return {"fingerprint": fp, "dir": str(d)}


def parse_vins(text) -> list:
    import re
    parts = [x.strip().upper() for x in re.split(r"[,，;；\s]+", text or "") if x.strip()]
    if not parts:
        raise ToolboxError("必须填写绑定 VIN（17 位，不支持生成通用包）")
    vins = []
    for v in parts:
        if not re.match(r"^[A-HJ-NPR-Z0-9]{17}$", v):
            raise ToolboxError("VIN 格式不正确：%s\n应为 17 位字母数字，不能含 I / O / Q" % v)
        if v not in vins:
            vins.append(v)
    if len(vins) > 16:
        raise ToolboxError("一次最多绑定 16 个 VIN")
    return vins


def parse_single_vin(text) -> str:
    """客户刷写包只允许绑定一台车：校验并返回单个 VIN。"""
    vins = parse_vins(text)
    if len(vins) != 1:
        raise ToolboxError("客户刷写包只支持 1 台车的 VIN（当前填写了 %d 个）" % len(vins))
    return vins[0]


def inspect_package(path):
    """检查待打包的组件包（文件夹或 zip），返回 (meta, 文件数, 原始总大小)。"""
    bp = _import_pack()
    files = bp.load_input(str(path))
    meta, ordered, total = bp.parse_and_validate_manifest(files)
    return meta, len(ordered), total


def output_name(meta, vins) -> str:
    suffix = vins[0] if len(vins) == 1 else "%s-MULTI%d" % (vins[0], len(vins))
    return "%s-%s-Seq%s-%s.bota" % (meta["name"], meta["version"], meta["seq"], suffix)


def build_bota(input_path, vins, out_path, pack_data_dir, key_override=None) -> dict:
    """与 Packer v2.2 完全相同的加密 + 签名 + 本机验签流程。

    密钥选择：key_override（32 字节）> 单 VIN 且 data\\vin_keys.json 里存在该车独立密钥 >
    data\\secret.key（共享密钥，普通车）。
    """
    bp = _import_pack()
    d = Path(pack_data_dir)
    files = bp.load_input(str(input_path))
    meta, ordered, total = bp.parse_and_validate_manifest(files)
    if not vins:
        raise ToolboxError("必须绑定至少一个 VIN")
    payload = bp.build_payload(files, ordered, vins, legacy=False)
    if len(payload) > MAX_FILES_SIZE:
        raise ToolboxError("包体超过车机 30MB 限制")
    aes_cls = bp.load_aead()
    key = _key_bytes_from_any(key_override) if key_override is not None else None
    if key is None and len(vins) == 1:
        key = get_vin_key(pack_data_dir, vins[0])
    if key is None:
        key = bp.read_key(str(d / "secret.key"))
    sign_key = bp.load_sign_private(str(d / "sign_private.pem"))
    blob, sig = bp.encrypt_package(payload, meta, key, aes_cls(key), vins, sign_key=sign_key)

    # 本机立即用公钥解密验签，确保车机一定能通过
    public_key = bp.load_sign_public(str(d / "sign_public.pem"))
    outer = bp.parse_outer(blob)
    try:
        plain = aes_cls(key).decrypt(outer["nonce"], outer["ct"], outer["aad"])
    except Exception:
        raise ToolboxError("本机复核失败：生成包无法用当前密钥解密")
    outer_meta, outer_vins, sig2 = bp.verify_outer_meta_and_signature(outer, plain, public_key)
    files2, order2, vins2 = bp.parse_payload(plain)
    meta2 = bp.manifest_meta(files2)
    if outer_meta != meta2 or outer_vins != vins2 or vins2 != vins or meta2 != meta:
        raise ToolboxError("本机复核失败：包元数据或 VIN 不一致")

    out_path = os.path.abspath(str(out_path))
    tmp = out_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(blob)
    os.replace(tmp, out_path)
    return {
        "path": out_path,
        "size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "name": meta["name"],
        "version": meta["version"],
        "seq": meta["seq"],
        "vins": vins,
        "files": len(order2),
        "plain_bytes": total,
        "sig_bytes": len(sig),
    }


def inspect_bota_bytes(blob: bytes, pack_data_dir) -> dict:
    """解密并验签一个 .bota，返回组件信息；共享密钥或该车独立密钥都能识别。"""
    bp = _import_pack()
    d = Path(pack_data_dir)
    aes_cls = bp.load_aead()
    try:
        outer = bp.parse_outer(blob)
    except SystemExit:
        raise ToolboxError("不是有效的 .bota 加密包")
    except Exception as e:
        raise ToolboxError("不是有效的 .bota 加密包：%s" % e)
    keys = []
    try:
        fields = bp.split_meta_fields(outer.get("meta_text", ""))
        vins_meta = [x.strip().upper() for x in str(fields.get("vin", "")).split(",") if x.strip()]
    except Exception:
        vins_meta = []
    if len(vins_meta) == 1:
        try:
            vk = get_vin_key(pack_data_dir, vins_meta[0])
        except ToolboxError:
            vk = None
        if vk:
            keys.append(("独立", vk))
    try:
        keys.append(("共享", bp.read_key(str(d / "secret.key"))))
    except SystemExit:
        pass
    plain = None
    for _label, k in keys:
        try:
            plain = aes_cls(k).decrypt(outer["nonce"], outer["ct"], outer["aad"])
            break
        except Exception:
            continue
    if plain is None:
        raise ToolboxError("解密失败：这个 .bota 不是用本机共享 secret.key 或该车独立密钥打包的")
    public_key = bp.load_sign_public(str(d / "sign_public.pem"))
    try:
        outer_meta, outer_vins, _sig = bp.verify_outer_meta_and_signature(outer, plain, public_key)
        files, order, vins = bp.parse_payload(plain)
        meta = bp.manifest_meta(files)
    except SystemExit as e:
        raise ToolboxError("签名/内容校验失败（%s）" % e)
    except Exception as e:
        raise ToolboxError("签名/内容校验失败：%s" % e)
    return {
        "name": meta["name"],
        "version": meta["version"],
        "seq": str(meta["seq"]),
        "vins": vins,
        "files": len(order),
        "size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
    }


def inspect_bota_file(path, pack_data_dir) -> dict:
    return inspect_bota_bytes(Path(path).read_bytes(), pack_data_dir)


# ---------------------------------------------------------------------------
# 组件包扫描 / 历史出包目录
# ---------------------------------------------------------------------------
def default_desktop_dir() -> Path:
    return Path.home() / "Desktop"


def default_pkg_root() -> Path:
    """默认组件包来源文件夹：桌面的「组件」目录（不存在时退回桌面）。"""
    d = default_desktop_dir() / "组件"
    return d if d.is_dir() else default_desktop_dir()


def default_out_dir() -> Path:
    """默认历史出包文件夹：桌面的「加密包」目录。"""
    return default_desktop_dir() / "加密包"


def default_client_out_dir() -> Path:
    """默认客户自助刷写包输出文件夹：桌面的「客户刷写包」目录。"""
    return default_desktop_dir() / "客户刷写包"


def resolve_client_tools(cfg: dict | None = None) -> dict:
    """定位随工具箱分发的客户刷写端模板 exe 与 Bavarian SSH 打开客户端。"""
    cfg = cfg if isinstance(cfg, dict) else _read_raw_config()
    here = app_dir()
    cands_exe = []
    env = os.environ.get("BIMMERLAB_CLIENT_EXE", "").strip().strip('"')
    if env:
        cands_exe.append(Path(env))
    if cfg.get("client_exe"):
        cands_exe.append(Path(str(cfg["client_exe"]).strip().strip('"')))
    for base in (here, here.parent, here.parent.parent):
        for name in ("BimmerLab-客户刷写端.exe", "BimmerLab-Client.exe"):
            cands_exe.append(base / name)
        cands_exe.append(base / "_dist_client" / "BimmerLab-客户刷写端.exe")
        cands_exe.append(base / "_dist_client" / "BimmerLab-Client.exe")
        cands_exe.append(base / "BimmerLab-Toolbox" / "BimmerLab-客户刷写端.exe")
        cands_exe.append(base / "BimmerLab-Toolbox" / "BimmerLab-Client.exe")

    def first_file(paths, pred=None):
        seen = set()
        for p in paths:
            try:
                key = os.path.normcase(os.path.abspath(str(p)))
            except Exception:
                continue
            if key in seen:
                continue
            seen.add(key)
            try:
                if p.is_file() and (pred is None or pred(p)):
                    return str(p.resolve())
            except Exception:
                continue
        return ""

    exe = first_file(cands_exe)
    bav_cands = []
    env_b = os.environ.get("BIMMERLAB_BAVARIAN_EXE", "").strip().strip('"')
    if env_b:
        bav_cands.append(Path(env_b))
    if cfg.get("bavarian_exe"):
        bav_cands.append(Path(str(cfg["bavarian_exe"]).strip().strip('"')))
    for base in (here, here.parent, here.parent.parent):
        bav_cands.append(base / "Bavarian-SSH客户端" / "bavarian-ssh-client.exe")
        bav_cands.append(base / "BimmerLab-Toolbox" / "Bavarian-SSH客户端" / "bavarian-ssh-client.exe")
    for base in (here, here.parent):
        for pat in ("Bavarian*/bavarian-ssh-client*.exe", "**/Bavarian*/bavarian-ssh-client*.exe"):
            try:
                bav_cands += sorted(base.glob(pat))
            except Exception:
                pass
    bavarian = first_file(
        bav_cands,
        pred=lambda p: p.name.lower().startswith("bavarian-ssh-client") and p.suffix.lower() == ".exe")
    return {"client_exe": exe, "bavarian_exe": bavarian}


def export_client_package(package_paths, out_dir, progress_cb=None, cfg=None, channel_path=None,
                          deploy_dir=None, vin=None) -> dict:
    """导出客户自助刷写包 ZIP（不含任何密钥/私钥/授权库）；channel_path 可选 1.5.6 完整通道 .bota；
    deploy_dir 可选 素车首次部署套件（deploy.key + pkg 模板）。"""
    import client_core
    tools = resolve_client_tools(cfg)
    if not tools["client_exe"]:
        raise ToolboxError(
            "找不到客户刷写端模板 exe（BimmerLab-客户刷写端.exe）。\n"
            "请确认它和工具箱放在同一文件夹里，或重新解压完整软件包。")
    if not tools["bavarian_exe"]:
        raise ToolboxError(
            "找不到 Bavarian SSH 打开客户端（Bavarian-SSH客户端\\bavarian-ssh-client.exe）。\n"
            "请确认工具箱目录里的 Bavarian-SSH客户端 文件夹完整。")
    try:
        return client_core.export_client_package(
            package_paths, out_dir, tools["client_exe"], tools["bavarian_exe"], progress_cb=progress_cb,
            channel_path=channel_path, deploy_dir=deploy_dir, vin=vin)
    except client_core.ClientPackageError as e:
        raise ToolboxError(str(e))


def channel_builder_info(cfg: dict | None = None, channel_data_dir=None) -> dict:
    """检查导出「1.5.6 完整通道包」所需的模板与签名材料是否齐备（只返回状态，不读取/暴露私钥内容）。"""
    d = None
    if channel_data_dir:
        d = Path(str(channel_data_dir))
    elif isinstance(cfg, dict) and cfg.get("ota_data_dir"):
        d = Path(str(cfg["ota_data_dir"]))
    else:
        try:
            d = Path(get_paths(create=False)["ota_data_dir"])
        except Exception:
            d = None
    if d is None:
        return {"ok": False, "dir": "", "missing": ["无法定位本地 OTA 数据目录"]}
    need = ["pkg/manifest.txt", "pkg/post.sh", "pkg/bota_crypt", "secret.key",
            "sign_private.pem", "sign_public.pem"]
    missing = [rel for rel in need if not (d / rel).is_file()]
    return {"ok": not missing, "dir": str(d), "missing": missing}


def export_client_package_auto(component_paths=None, bota_paths=None, vin="", out_dir=None,
                               pack_data_dir=None, progress_cb=None, cfg=None,
                               include_channel=False, channel_data_dir=None, first_deploy=False) -> dict:
    """客户刷写包一步生成：把原始组件包按 VIN 临时加密签名，再与已有 .bota 一起打包。

    - component_paths：桌面组件包文件夹 / zip（需要技师本机密钥临时加密签名）
    - bota_paths：已签名且已绑定该 VIN 的 .bota（原样写入，用于兼容旧流程）
    - vin：客户车辆 VIN，必须且只能有 1 个
    - include_channel：同时生成绑定该 VIN 的 1.5.6 完整通道 .bota（放「通道包\」，客户刷写端排最前刷入）
    - first_deploy：在 include_channel 基础上打包素车首次部署套件（通道包\\deploy\\：deploy.key + pkg 模板），
      客户刷写端在车机没有 /api/secure 时走 SSH 直接部署 1.5.6；同时为该 VIN 生成/沿用本车独立 AES 密钥
      （存于 pack_data_dir\\vin_keys.json），之后这台车的所有 .bota 都自动用它加密。
    - 临时 .bota 只写入 ZIP，不留在本机；ZIP 不含 sign_private.pem / sign_public.pem / 共享 secret.key / clients.json。
    """
    import client_core
    comp_input = [str(x).strip() for x in (component_paths or []) if str(x).strip()]
    bota_input = [str(x).strip() for x in (bota_paths or []) if str(x).strip()]
    if not comp_input and not bota_input and not include_channel:
        raise ToolboxError("请先选择至少一个组件包，或勾选「同时刷入 1.5.6 完整通道」")
    vin_clean = parse_single_vin(vin)
    if first_deploy and not include_channel:
        raise ToolboxError("「首次部署」必须同时包含 1.5.6 完整通道（请勾选「同时刷入 1.5.6 完整通道」）")
    if first_deploy and not pack_data_dir:
        raise ToolboxError("首次部署需要本地打包数据目录（用于保存本车独立密钥 vin_keys.json）")
    seen_tokens = {}
    seen_names = set()
    bota_resolved = []
    if bota_input:
        try:
            bcheck = client_core.validate_package_set(bota_input)
        except client_core.ClientPackageError as e:
            raise ToolboxError(str(e))
        if bcheck["vin"] != vin_clean:
            raise ToolboxError(
                "所选 .bota 绑定的 VIN（%s）与输入的 VIN（%s）不一致。\n"
                "客户刷写包只能绑定同一台车。" % (bcheck["vin"], vin_clean))
        for it in bcheck["packages"]:
            tok = "%s|%s|%s" % (it["name"], it["version"], it["seq"])
            if tok in seen_tokens:
                raise ToolboxError("组件包重复：%s %s（Seq %s）" % (it["name"], it["version"], it["seq"]))
            seen_tokens[tok] = it["file"]
            seen_names.add(it["file"].lower())
            bota_resolved.append(it["path"])
        if first_deploy:
            raise ToolboxError(
                "「首次部署」只能搭配原始组件包（文件夹 / zip）自动加密生成；\n"
                "已签名 .bota 是按打包时的密钥加密的，无法确认与本车独立密钥一致。\n"
                "请移除已选 .bota 后重试，或取消勾选「首次部署」。")

    metas = []
    for raw in comp_input:
        p = Path(raw)
        if not p.exists():
            raise ToolboxError("找不到组件包：%s" % raw)
        try:
            meta, file_count, total = inspect_package(str(p))
        except ToolboxError:
            raise
        except Exception as e:
            raise ToolboxError("组件包无法读取：%s\n%s" % (p.name, e))
        tok = "%s|%s|%s" % (meta["name"], meta["version"], meta["seq"])
        if tok in seen_tokens:
            raise ToolboxError("组件包重复：%s %s（Seq %s）" % (meta["name"], meta["version"], meta["seq"]))
        out_name = output_name(meta, [vin_clean])
        if out_name.lower() in seen_names:
            raise ToolboxError("存在同名组件包：%s" % out_name)
        seen_tokens[tok] = p.name
        seen_names.add(out_name.lower())
        metas.append((p, meta, file_count, total, out_name))

    def emit(pct, text=""):
        if not progress_cb:
            return
        try:
            progress_cb(max(0.0, min(100.0, float(pct))), str(text or ""))
        except Exception:
            pass

    if metas:
        check_pack_keys(pack_data_dir)
    stage = tempfile.mkdtemp(prefix="bl_client_stage_")
    key_tmp_path = None
    try:
        channel_path = None
        channel_meta = None
        deploy_dir = None
        key_bytes = None
        vin_key_created = False
        if include_channel:
            cinfo = channel_builder_info(cfg, channel_data_dir)
            if not cinfo["ok"]:
                raise ToolboxError(
                    "无法生成 1.5.6 完整通道包：缺少模板或签名材料\n%s\n缺少：%s" % (
                        cinfo["dir"] or "未找到数据目录", "、".join(cinfo["missing"])))
            # 密钥：首次部署 → 生成/沿用本车独立密钥；普通含通道 → 若该 VIN 已有独立密钥则沿用，否则共享 key
            if first_deploy:
                had_key = bool(get_vin_key(pack_data_dir, vin_clean))
                key_bytes = ensure_vin_key(pack_data_dir, vin_clean)
                vin_key_created = not had_key
                if key_bytes:
                    fd, key_tmp_path = tempfile.mkstemp(prefix="bl_vinkey_", suffix=".key")
                    with os.fdopen(fd, "wb") as kf:
                        kf.write(key_bytes)
            else:
                key_bytes = get_vin_key(pack_data_dir, vin_clean)
                if key_bytes:
                    fd, key_tmp_path = tempfile.mkstemp(prefix="bl_vinkey_", suffix=".key")
                    with os.fdopen(fd, "wb") as kf:
                        kf.write(key_bytes)
            emit(1.0, "生成 1.5.6 完整通道包并绑定 VIN…")
            import oneclick_core as _core
            ch_seq = int(getattr(_core, "BASE_SEQ", 153))
            ch_name = "%s-%s-Seq%d-%s.bota" % (
                getattr(_core, "TARGET_NAME", client_core.CHANNEL_NAME),
                getattr(_core, "TARGET_VERSION", client_core.CHANNEL_VERSION), ch_seq, vin_clean)
            ch_path = os.path.join(stage, ch_name)
            try:
                _core.build_signed_package(cinfo["dir"], vin_clean, ch_seq, ch_path,
                                           key_path_override=key_tmp_path,
                                           log_cb=lambda s: emit(2.0, str(s)))
            except Exception as e:
                raise ToolboxError("生成 1.5.6 完整通道包失败：%s" % e)
            try:
                channel_meta = client_core.read_channel_bota(ch_path, vin_clean)
            except Exception as e:
                raise ToolboxError("1.5.6 完整通道包本机复核失败：%s" % e)
            channel_path = ch_path
            emit(12.0, "1.5.6 完整通道包已生成并绑定 VIN")

            if first_deploy:
                emit(12.5, "打包素车首次部署套件（通道模板 + 本车独立密钥）…")
                deploy_dir = os.path.join(stage, "deploy")
                dst_pkg = Path(deploy_dir) / "pkg"
                dst_pkg.mkdir(parents=True, exist_ok=True)
                src_pkg = Path(cinfo["dir"]) / "pkg"
                for fp in sorted(src_pkg.rglob("*")):
                    if fp.is_file():
                        rel = fp.relative_to(src_pkg)
                        target = dst_pkg / rel
                        target.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(str(fp), str(target))
                # 首次部署模板的 manifest.txt seq 与通道包保持一致
                mp = dst_pkg / "manifest.txt"
                raw_lines = mp.read_text(encoding="utf-8").splitlines()
                out_lines = []
                replaced_seq = False
                for ln in raw_lines:
                    if ln.strip().startswith("seq="):
                        out_lines.append("seq=%d" % ch_seq)
                        replaced_seq = True
                    else:
                        out_lines.append(ln)
                if not replaced_seq:
                    out_lines.append("seq=%d" % ch_seq)
                mp.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")
                with open(os.path.join(deploy_dir, client_core.CLIENT_DEPLOY_KEY_NAME), "wb") as kf:
                    kf.write(key_bytes)

        comp_start = 13.0 if include_channel else 0.0
        comp_end = 34.0 if include_channel else 28.0
        staged = []
        n_comp = len(metas)
        for idx, (src, meta, _fc, _total, out_name) in enumerate(metas, 1):
            emit(comp_start + (idx - 1) * (comp_end - comp_start) / max(1, n_comp),
                 "加密并签名 (%d/%d)：%s %s…" % (idx, n_comp, meta["name"], meta["version"]))
            outpath = os.path.join(stage, out_name)
            build_bota(str(src), [vin_clean], outpath, pack_data_dir, key_override=key_bytes)
            staged.append(outpath)
        base_pct = comp_end if metas else comp_start

        def exp_cb(p, text=""):
            emit(base_pct + (100.0 - base_pct) * min(100.0, max(0.0, float(p))) / 100.0, text)

        res = export_client_package(staged + bota_resolved, str(out_dir),
                                    progress_cb=exp_cb, cfg=cfg, channel_path=channel_path,
                                    deploy_dir=deploy_dir, vin=vin_clean)
        res["vin"] = vin_clean
        res["generated_count"] = len(staged)
        res["generated_botas"] = [os.path.basename(x) for x in staged]
        res["source_count"] = len(staged) + len(bota_resolved)
        res["channel_included"] = bool(channel_path)
        res["channel_file"] = channel_meta["file"] if channel_meta else ""
        res["channel_size"] = int(channel_meta["size"]) if channel_meta else 0
        res["first_deploy"] = bool(first_deploy)
        res["deploy_included"] = bool(deploy_dir)
        res["deploy_file_count"] = (sum(1 for fp in Path(deploy_dir).rglob("*") if fp.is_file())
                                    if deploy_dir else 0)
        res["vin_key_created"] = bool(vin_key_created)
        res["per_vin_key"] = bool(key_bytes)
        return res
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        if key_tmp_path:
            try:
                os.remove(key_tmp_path)
            except Exception:
                pass


def _quick_manifest_meta(text):
    meta = {"name": "", "version": "", "seq": ""}
    if not text:
        return None
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("name="):
            meta["name"] = s.split("=", 1)[1].strip()
        elif s.startswith("version="):
            meta["version"] = s.split("=", 1)[1].strip()
        elif s.startswith("seq="):
            meta["seq"] = s.split("=", 1)[1].strip()
    if not meta["name"] or not meta["version"] or not meta["seq"]:
        return None
    if not meta["seq"].isdigit():
        return None
    return meta


def _quick_zip_meta(zp: Path):
    import zipfile
    try:
        with zipfile.ZipFile(zp) as zf:
            infos = []
            names = []
            for i in zf.infolist():
                if i.is_dir():
                    continue
                nm = i.filename.replace("\\", "/")
                if "__MACOSX/" in nm or nm.endswith("/.DS_Store"):
                    continue
                infos.append(i)
                names.append(nm)
            if not names:
                return None
            prefix = ""
            roots = [n.split("/")[0] + "/" if "/" in n else "" for n in names]
            if roots and roots[0] and all(r == roots[0] for r in roots):
                prefix = roots[0]
            # 与 bota_pack.collect_from_zip 一样：zip 内不能有重名文件（否则打包必失败，直接不收录）
            seen_bases = set()
            target = None
            for i, nm in zip(infos, names):
                rel = nm[len(prefix):] if prefix and nm.startswith(prefix) else nm
                base = rel.split("/")[-1]
                if not base or base.startswith(".") or base in ("Thumbs.db", "desktop.ini"):
                    continue
                if base in seen_bases:
                    return None
                seen_bases.add(base)
                if rel == "manifest.txt":
                    target = i
            if target is None or target.file_size > 128 * 1024:
                return None
            return _quick_manifest_meta(zf.read(target).decode("utf-8-sig", "replace"))
    except Exception:
        return None


def find_component_packages(root, max_depth=3) -> list:
    """扫描组件包文件夹下所有可用组件包（含 manifest.txt 的目录，或 zip）。

    返回按修改时间倒序的列表，每项：
    {path, kind('dir'|'zip'), folder, name, version, seq, mtime, size}
    """
    rootp = Path(root).expanduser()
    if not rootp.is_dir():
        raise ToolboxError("组件包文件夹不存在：%s" % root)
    try:
        rootp = rootp.resolve()
    except Exception:
        pass
    skip = {"bimmerlab-ota", "__pycache__", "node_modules", ".git",
            "$recycle.bin", "system volume information"}
    out = []
    seen = set()

    def add_item(path, kind, meta, mtime, size=0):
        key = os.path.normcase(str(path))
        if key in seen:
            return
        seen.add(key)
        out.append({
            "path": str(path),
            "kind": kind,
            "folder": path.name,
            "name": meta["name"],
            "version": meta["version"],
            "seq": meta["seq"],
            "mtime": float(mtime or 0),
            "size": int(size or 0),
        })

    def check_dir(d: Path) -> bool:
        mf = d / "manifest.txt"
        if not mf.is_file():
            return False
        try:
            if mf.stat().st_size > 128 * 1024:
                return False
            meta = _quick_manifest_meta(mf.read_text(encoding="utf-8-sig", errors="replace"))
            if not meta:
                return False
            add_item(d, "dir", meta, d.stat().st_mtime, 0)
            return True
        except Exception:
            return False

    def check_zip(p: Path):
        meta = _quick_zip_meta(p)
        if not meta:
            return
        try:
            st = p.stat()
            add_item(p, "zip", meta, st.st_mtime, st.st_size)
        except Exception:
            pass

    def walk(d: Path, depth: int):
        try:
            entries = list(d.iterdir())
        except Exception:
            return
        for ch in entries:
            try:
                if ch.is_dir():
                    if ch.name.startswith(".") or ch.name.lower() in skip:
                        continue
                    if check_dir(ch):
                        continue
                    if depth < max_depth:
                        walk(ch, depth + 1)
                elif ch.is_file() and ch.suffix.lower() == ".zip":
                    check_zip(ch)
            except Exception:
                continue

    if not check_dir(rootp):
        walk(rootp, 1)
        # 根目录本身可能直接放着 zip / 组件包文件夹，walk 已覆盖子项
    out.sort(key=lambda x: x["mtime"], reverse=True)
    return out


def list_bota_history(out_dir, limit=200) -> list:
    """列出历史出包文件夹里的 .bota，按修改时间倒序。"""
    d = Path(out_dir)
    out = []
    if not d.is_dir():
        return out
    try:
        files = [p for p in d.iterdir() if p.is_file() and p.suffix.lower() == ".bota"]
    except Exception:
        return out
    items = []
    for p in files:
        try:
            st = p.stat()
        except Exception:
            continue
        items.append((st.st_mtime, p, st.st_size))
    items.sort(key=lambda x: x[0], reverse=True)
    for mt, p, sz in items[:limit]:
        out.append({
            "path": str(p),
            "name": p.name,
            "size": sz,
            "mtime": mt,
            "mtime_text": _dt.datetime.fromtimestamp(mt).strftime("%Y-%m-%d %H:%M"),
        })
    return out


# ---------------------------------------------------------------------------
# 授权码管理（读写格式与 bota_sign_server 完全一致）
# ---------------------------------------------------------------------------
def _sign_module():
    import bota_sign_server
    return bota_sign_server


def _parse_expires(text):
    if not text:
        return None
    try:
        s = str(text).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = _dt.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.astimezone()
        return dt
    except Exception:
        return None


def _fmt_dt(text, with_year=True, short=False):
    dt = _parse_expires(text)
    if not dt:
        return "—"
    if short:
        return dt.strftime("%m-%d %H:%M")
    return dt.strftime("%Y-%m-%d %H:%M") if with_year else dt.strftime("%m-%d %H:%M")


def load_clients_safe(clients_path) -> dict:
    ss = _sign_module()
    try:
        return ss.load_clients(clients_path)
    except Exception as e:
        raise ToolboxError(str(e))


def list_code_rows(clients_path) -> list:
    data = load_clients_safe(clients_path)
    codes = data.get("codes", {})
    now = _now_local()
    rows = []
    for code, rec in codes.items():
        if not isinstance(rec, dict):
            continue
        exp = _parse_expires(rec.get("expires"))
        max_uses = int(rec.get("max_uses", 0) or 0)
        uses = int(rec.get("uses", 0) or 0)
        if not rec.get("enabled", True):
            state = "停用"
        elif exp is not None and exp <= now:
            state = "过期"
        elif max_uses > 0 and uses >= max_uses:
            state = "用完"
        else:
            state = "有效"
        rows.append({
            "code": code,
            "name": str(rec.get("name", "")),
            "vin": str(rec.get("vin", "")),
            "expires": str(rec.get("expires", "")),
            "expires_text": _fmt_dt(rec.get("expires")),
            "max_uses": max_uses,
            "uses": uses,
            "times_text": ("%d/不限" % uses) if max_uses == 0 else ("%d/%d" % (uses, max_uses)),
            "state": state,
            "last_used": str(rec.get("last_used", "") or ""),
            "last_used_text": _fmt_dt(rec.get("last_used"), short=True) if rec.get("last_used") else "—",
            "created": str(rec.get("created", "")),
        })
    # 新建的排前面（按创建时间倒序，没有 created 的保持原顺序）
    rows.sort(key=lambda r: r["created"] or "", reverse=True)
    return rows


def code_summary(rows) -> dict:
    valid = sum(1 for r in rows if r["state"] == "有效")
    return {"total": len(rows), "valid": valid}


# ---------------------------------------------------------------------------
# VIN 库（授权码 VIN + 软件内读取/写入/填写的 VIN 自动记录）
# ---------------------------------------------------------------------------
VIN_RECORDS_FILENAME = "vin_records.json"
_VIN_RECORDS_LOCK = threading.RLock()


def _vin_records_path(clients_path) -> Path:
    return Path(str(clients_path)).expanduser().resolve().parent / VIN_RECORDS_FILENAME


def load_vin_records(clients_path) -> dict:
    p = _vin_records_path(clients_path)
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(obj, dict) and isinstance(obj.get("vins"), dict):
            return obj
    except Exception:
        pass
    return {"version": 1, "vins": {}}


def _save_vin_records(clients_path, data) -> None:
    p = _vin_records_path(clients_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, p)


def record_vins(clients_path, vins, source="软件记录") -> list:
    """把软件里读取 / 写入 / 填写的合法 VIN 记入加密打包页 VIN 库（独立文件，不改 clients.json）。"""
    if isinstance(vins, str):
        vins = [vins]
    clean = []
    for raw in vins or []:
        v = str(raw or "").strip().upper()
        if not re.match(r"^[A-HJ-NPR-Z0-9]{17}$", v):
            continue
        if v not in clean:
            clean.append(v)
    if not clean:
        return []
    src = str(source or "软件记录").strip()[:32] or "软件记录"
    now = _iso(_now_local())
    try:
        with _VIN_RECORDS_LOCK:
            data = load_vin_records(clients_path)
            store = data.setdefault("vins", {})
            for v in clean:
                it = store.get(v)
                if not isinstance(it, dict):
                    it = {"vin": v, "first_seen": now, "last_seen": "", "sources": [], "last_source": "",
                          "count": 0}
                sources = [str(s) for s in (it.get("sources") or []) if s]
                if src not in sources:
                    sources.append(src)
                it["vin"] = v
                it["first_seen"] = it.get("first_seen") or now
                it["last_seen"] = now
                it["last_source"] = src
                it["sources"] = sources[-8:]
                it["count"] = int(it.get("count") or 0) + 1
                store[v] = it
            data["version"] = 1
            _save_vin_records(clients_path, data)
    except Exception:
        pass
    return clean


def record_vin(clients_path, vin, source="软件记录"):
    got = record_vins(clients_path, [vin], source)
    return got[0] if got else ""


def authorized_vin_library(clients_path) -> list:
    """VIN 库：合并 clients.json 里的授权 VIN 与软件自动记录的所有 VIN。

    授权码部分不管当前有效 / 过期 / 用完 / 停用都收录；另外本地 OTA、加密打包、
    客户刷写包、授权码里读取 / 写入 / 填写的 VIN 也会自动记录并出现在同一个库中。
    """
    rows = list_code_rows(clients_path)
    lib = {}
    for r in rows:
        vin = (r.get("vin") or "").strip().upper()
        if not vin:
            continue
        item = lib.get(vin)
        if not item:
            item = {
                "vin": vin,
                "names": [],
                "codes": 0,
                "valid_codes": 0,
                "last_created": "",
                "last_expires": "",
                "last_expires_text": "—",
                "last_used": "",
                "any_valid": False,
            }
            lib[vin] = item
        name = (r.get("name") or "").strip()
        if name and name not in item["names"]:
            item["names"].append(name)
        item["codes"] += 1
        if r.get("state") == "有效":
            item["valid_codes"] += 1
            item["any_valid"] = True
        if (r.get("created") or "") >= (item["last_created"] or ""):
            item["last_created"] = r.get("created") or ""
            item["last_expires"] = r.get("expires") or ""
            item["last_expires_text"] = r.get("expires_text") or "—"
        if (r.get("last_used") or "") >= (item["last_used"] or ""):
            item["last_used"] = r.get("last_used") or ""
    records = load_vin_records(clients_path).get("vins") or {}
    for raw_vin, rec in records.items():
        vin = str(raw_vin or "").strip().upper()
        if not vin or not isinstance(rec, dict):
            continue
        item = lib.get(vin)
        if not item:
            item = {
                "vin": vin,
                "names": [],
                "codes": 0,
                "valid_codes": 0,
                "last_created": "",
                "last_expires": "",
                "last_expires_text": "—",
                "last_used": "",
                "any_valid": False,
            }
            lib[vin] = item
    out = list(lib.values())
    for it in out:
        rec = records.get(it["vin"])
        if not isinstance(rec, dict):
            rec = records.get(str(it["vin"]).lower())
        recorded = isinstance(rec, dict)
        sources = [str(s) for s in ((rec or {}).get("sources") or []) if s]
        last_seen = str((rec or {}).get("last_seen") or "")
        it["recorded"] = recorded
        it["record_sources"] = sources[-4:]
        it["record_count"] = int((rec or {}).get("count") or 0) if recorded else 0
        it["last_seen"] = last_seen
        it["last_seen_text"] = _fmt_dt(last_seen) if last_seen else "—"
        names = it["names"]
        if names:
            it["name_text"] = " / ".join(names[:3]) + (" 等" if len(names) > 3 else "")
        elif sources:
            it["name_text"] = sources[-1] + (" 等" if len(sources) > 1 else "")
        elif recorded:
            it["name_text"] = "软件记录"
        else:
            it["name_text"] = "—"
        if it["any_valid"]:
            it["state_text"] = "有效 %d" % it["valid_codes"]
        elif it["codes"]:
            it["state_text"] = "无有效码"
        elif recorded:
            it["state_text"] = "已记录"
        else:
            it["state_text"] = "无有效码"
        if it["any_valid"] and it["last_expires_text"] not in ("", "—"):
            it["last_activity_text"] = it["last_expires_text"]
        elif recorded and it["last_seen_text"] != "—":
            it["last_activity_text"] = it["last_seen_text"]
        else:
            it["last_activity_text"] = it["last_expires_text"] or "—"
        it["count_text"] = ("%d 次" % it["codes"]) if it["codes"] else ("记录" if recorded else "—")
        it["_sort_key"] = max(it.get("last_created") or "", last_seen or "")
    out.sort(key=lambda x: (x.get("_sort_key") or "", x.get("last_expires") or ""), reverse=True)
    for it in out:
        it.pop("_sort_key", None)
    return out


def add_code(clients_path, name, vin, days, max_uses) -> dict:
    ss = _sign_module()
    core = ss.core
    vin_c = core.clean_vin(vin)
    if not vin_c:
        raise ToolboxError("VIN 格式不正确（必须 17 位，不含 I/O/Q）")
    try:
        days = int(days)
    except Exception:
        raise ToolboxError("有效天数必须是整数")
    if days <= 0:
        raise ToolboxError("有效天数必须大于 0")
    try:
        max_uses = int(max_uses)
    except Exception:
        raise ToolboxError("可用次数必须是整数")
    if max_uses < 0:
        raise ToolboxError("可用次数不能为负数（0 表示不限次数）")
    name = (name or "").strip() or "客户"
    with ss.CODE_LOCK:
        data = load_clients_safe(clients_path)
        code = ss.gen_code()
        while code in data["codes"]:
            code = ss.gen_code()
        now = _now_local()
        expires = now + _dt.timedelta(days=days)
        rec = {
            "name": name,
            "vin": vin_c,
            "created": _iso(now),
            "expires": _iso(expires),
            "enabled": True,
            "max_uses": max_uses,
            "uses": 0,
        }
        data["codes"][code] = rec
        ss.save_clients(clients_path, data)
    return {"code": code, "rec": rec, "days": days}


def revoke_code(clients_path, code) -> dict:
    ss = _sign_module()
    code = str(code or "").strip().upper()
    with ss.CODE_LOCK:
        data = load_clients_safe(clients_path)
        rec = data["codes"].get(code)
        if not rec:
            raise ToolboxError("找不到这个授权码：%s" % code)
        rec["enabled"] = False
        data["codes"][code] = rec
        ss.save_clients(clients_path, data)
    return {"code": code, "rec": rec}


# ---------------------------------------------------------------------------
# 授权服务（SignServer 在进程内线程里起停）
# ---------------------------------------------------------------------------
class SignServiceManager:
    def __init__(self, data_dir, clients_path, log_path, host=SERVICE_HOST, port=SERVICE_PORT):
        self.data_dir = Path(data_dir)
        self.clients_path = Path(clients_path)
        self.log_path = Path(log_path)
        self.host = str(host)
        self.port = int(port)
        self.httpd = None
        self.thread = None
        self.owned = False
        self.last_error = ""
        self.external = None
        self._lock = threading.Lock()

    def probe(self):
        try:
            req = urllib.request.Request("http://127.0.0.1:%d/api/health" % self.port, method="GET")
            with urllib.request.urlopen(req, timeout=1.2) as resp:
                obj = json.loads(resp.read().decode("utf-8"))
            if isinstance(obj, dict) and obj.get("ok"):
                return obj
        except Exception:
            pass
        return None

    def status(self) -> dict:
        if self.owned and self.httpd is not None:
            from_buy = {"state": "owned", "service": "BimmerLab-OTA-SignServer", "version": "1.3"}
            return from_buy
        ext = self.probe()
        if ext:
            self.external = ext
            return {"state": "external", "service": ext.get("service", ""), "version": ext.get("version", "")}
        self.external = None
        return {"state": "stopped", "error": self.last_error}

    def start(self) -> str:
        with self._lock:
            if self.owned and self.httpd is not None:
                return "owned"
            ext = self.probe()
            if ext:
                self.external = ext
                return "external"
            ss = _sign_module()
            core = ss.core
            try:
                core.check_resources(self.data_dir)
            except Exception as e:
                self.last_error = "数据文件不完整：%s" % e
                raise ToolboxError(self.last_error)
            try:
                if not self.clients_path.exists():
                    ss.save_clients(self.clients_path, {"codes": {}})
                state = ss.ServerState(self.data_dir, self.clients_path, self.log_path)
                httpd = ss.SignHTTPServer((self.host, self.port), ss.SignHandler)
                httpd.state = state
            except OSError as e:
                self.last_error = "无法监听 %s:%s：%s（可能端口被占用）" % (self.host, self.port, e)
                raise ToolboxError(self.last_error)
            except Exception as e:
                self.last_error = str(e)
                raise ToolboxError(self.last_error)
            t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.3}, daemon=True)
            t.start()
            self.httpd = httpd
            self.thread = t
            self.owned = True
            self.last_error = ""
            try:
                state.log("启动服务（BimmerLab 工具箱）· 监听 %s:%s" % (self.host, self.port))
            except Exception:
                pass
            return "owned"

    def stop(self) -> bool:
        with self._lock:
            if not self.owned or self.httpd is None:
                return False
            try:
                self.httpd.shutdown()
            except Exception:
                pass
            try:
                self.httpd.server_close()
            except Exception:
                pass
            try:
                if self.thread is not None:
                    self.thread.join(timeout=2.0)
            except Exception:
                pass
            self.httpd = None
            self.thread = None
            self.owned = False
            return True


def service_stats(log_path) -> dict:
    today = time.strftime("%Y-%m-%d")
    total = ok = fail = 0
    try:
        text = tail_text(log_path, max_lines=4000, max_bytes=600000)
    except Exception:
        text = ""
    for line in text.splitlines():
        if not line.startswith("[%s" % today):
            continue
        if ("出包成功" in line) or ("部署包成功" in line):
            total += 1
            ok += 1
        elif ("出包失败" in line) or ("拒绝 " in line):
            total += 1
            fail += 1
    return {"total": total, "ok": ok, "fail": fail}


def tail_text(path, max_lines=40, max_bytes=200000) -> str:
    p = Path(path)
    if not p.exists():
        return ""
    try:
        size = p.stat().st_size
        with open(p, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
            raw = f.read()
        text = raw.decode("utf-8", "replace")
        lines = text.splitlines()
        if size > max_bytes and lines:
            lines = lines[1:]
        return "\n".join(lines[-max_lines:])
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# 本地 OTA：组件包 (.bota) 直接刷入（由 component_flash 提供，客户版共用）
# ---------------------------------------------------------------------------
from component_flash import (  # noqa: E402,F401
    bind_core,
    flash_component_package,
    flasher_core,
    wait_component_install,
)
from admin_flash import (  # noqa: E402,F401
    ADMIN_MIN_PASSWORD_LEN,
    AdminFlashError,
    admin_flash_package,
    admin_inspect_source,
    admin_load_source,
    admin_password_configured,
    make_admin_password_fields,
    verify_admin_password,
)


# ---------------------------------------------------------------------------
# 打包后自检（--selftest <result.json>）
# ---------------------------------------------------------------------------
def run_selftest(out_path):
    res = {"ok": False, "frozen": bool(getattr(sys, "frozen", False)), "version": APP_VERSION,
           "paths": {}, "checks": {}, "error": ""}
    try:
        paths = get_paths()
        res["paths"] = {k: str(v) for k, v in paths.items() if isinstance(v, (Path, str))}
        # 1) 密钥
        keys = check_pack_keys(paths["pack_data_dir"])
        res["checks"]["keys"] = keys
        # 2) 授权码读写（临时文件，不碰真实数据）
        td = tempfile.mkdtemp(prefix="bl_toolbox_selftest_")
        try:
            tmp_clients = os.path.join(td, "clients.json")
            r = add_code(tmp_clients, "自检客户", "LBV8V5107GMD64354", 2, 2)
            rows = list_code_rows(tmp_clients)
            if not rows or rows[0]["code"] != r["code"] or rows[0]["state"] != "有效":
                raise ToolboxError("授权码生成/读取校验失败")
            revoke_code(tmp_clients, r["code"])
            rows = list_code_rows(tmp_clients)
            if rows[0]["state"] != "停用":
                raise ToolboxError("授权码撤销校验失败")
            # 2b) 已授权 VIN 库（同 VIN 多张授权码合并、多 VIN 去重）
            add_code(tmp_clients, "自检客户二", "LBV8V5107GMD64354", 1, 1)
            add_code(tmp_clients, "另一台车", "WBSLX9107DC986247", 1, 1)
            lib = authorized_vin_library(tmp_clients)
            if len(lib) != 2:
                raise ToolboxError("已授权 VIN 库去重校验失败：%d" % len(lib))
            first = [x for x in lib if x["vin"] == "LBV8V5107GMD64354"][0]
            if first["codes"] != 2 or "自检客户" not in first["names"] or "自检客户二" not in first["names"]:
                raise ToolboxError("已授权 VIN 库聚合校验失败")
            # 2c) 软件记录 VIN 自动合并进同一个库，且不改写 clients.json 的 codes 结构
            rec_vin = "WBA8E9G50GNT12345"
            if record_vins(tmp_clients, [rec_vin, "BADVIN", "wba8e9g50gnt12345"], "本地 OTA") != [rec_vin]:
                raise ToolboxError("VIN 自动记录校验失败")
            record_vin(tmp_clients, rec_vin, "加密打包")
            lib = authorized_vin_library(tmp_clients)
            if len(lib) != 3:
                raise ToolboxError("合并 VIN 库数量校验失败：%d" % len(lib))
            rec_item = [x for x in lib if x["vin"] == rec_vin][0]
            if (not rec_item.get("recorded") or rec_item["state_text"] != "已记录"
                    or "本地 OTA" not in rec_item["record_sources"]
                    or "加密打包" not in rec_item["record_sources"]
                    or not rec_item["name_text"].startswith("加密打包")):
                raise ToolboxError("VIN 自动记录字段校验失败")
            raw_clients = json.loads(Path(tmp_clients).read_text(encoding="utf-8"))
            if set(raw_clients.keys()) != {"codes"} or any("WBA8E9G50GNT12345" in str(v) for v in raw_clients["codes"].values()):
                raise ToolboxError("VIN 记录污染 clients.json")
            res["checks"]["codes"] = {"gen": r["code"], "ok": True}
            res["checks"]["vin_library"] = {"count": len(lib), "codes_of_sample": first["codes"],
                                            "recorded_sample": rec_vin, "ok": True}

            # 3) 打包 + 解密验签（临时组件包）
            pkg_dir = os.path.join(td, "SelfTest-OTA")
            os.makedirs(pkg_dir, exist_ok=True)
            Path(pkg_dir, "manifest.txt").write_text(
                "name=ToolboxSelfTest\nversion=0.0.1\nseq=1\nfile a.txt /tmp/bl_selftest_a.txt 644\npost post.sh\n",
                encoding="utf-8")
            Path(pkg_dir, "a.txt").write_text("selftest\n", encoding="utf-8")
            Path(pkg_dir, "post.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            meta, count, total = inspect_package(pkg_dir)
            outp = os.path.join(td, output_name(meta, ["LBV8V5107GMD64354"]))
            bres = build_bota(pkg_dir, ["LBV8V5107GMD64354"], outp, paths["pack_data_dir"])
            ires = inspect_bota_file(outp, paths["pack_data_dir"])
            if ires["name"] != "ToolboxSelfTest" or ires["vins"] != ["LBV8V5107GMD64354"]:
                raise ToolboxError("打包/解密验签结果不一致")
            res["checks"]["pack"] = {"size": bres["size"], "sha256": bres["sha256"][:16], "ok": True}

            # 3a) 管理员直刷：密码只存 PBKDF2 盐值哈希，验证逻辑可用
            af = make_admin_password_fields("s3lf-t3st")
            if not verify_admin_password(af, "s3lf-t3st") or verify_admin_password(af, "wrong-pwd"):
                raise ToolboxError("管理员密码哈希验证失败")
            if "s3lf-t3st" in json.dumps(af, ensure_ascii=False):
                raise ToolboxError("管理员密码哈希字段出现明文")
            res["checks"]["admin_auth"] = {"iter": af["admin_pwd_iter"], "ok": True}

            # 3b) 组件包扫描（文件夹 + 带顶层目录的 zip）与历史出包列表
            import zipfile
            zip_cat = os.path.join(td, "cat")
            os.makedirs(zip_cat, exist_ok=True)
            zip_path = os.path.join(zip_cat, "SelfTestZip-OTA.zip")
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.write(os.path.join(pkg_dir, "manifest.txt"), "SelfTestZip/manifest.txt")
                zf.write(os.path.join(pkg_dir, "a.txt"), "SelfTestZip/a.txt")
                zf.write(os.path.join(pkg_dir, "post.sh"), "SelfTestZip/post.sh")
            pkgs = find_component_packages(td)
            kinds = sorted({p["kind"] for p in pkgs})
            names = {p["name"] for p in pkgs}
            if kinds != ["dir", "zip"] or "ToolboxSelfTest" not in names:
                raise ToolboxError("组件包扫描校验失败：%d 个 / %s" % (len(pkgs), kinds))
            hist = list_bota_history(td)
            if not hist or os.path.basename(hist[0]["path"]) != os.path.basename(outp):
                raise ToolboxError("历史出包列表校验失败")
            res["checks"]["packages"] = {"count": len(pkgs), "kinds": kinds, "ok": True}
            res["checks"]["history"] = {"count": len(hist), "ok": True}

            # 3c) 客户自助刷写包导出：不含任何密钥文件，清单与 .bota 可被客户版校验
            import client_core
            client_out = os.path.join(td, "client_out")
            tools = resolve_client_tools()
            if not tools["client_exe"] or not tools["bavarian_exe"]:
                raise ToolboxError(
                    "客户刷写包自检失败：缺少模板 exe 或 Bavarian 客户端（%s）" % tools)
            cexp = export_client_package([outp], client_out)
            czip = cexp["path"]
            with zipfile.ZipFile(czip) as zf:
                znames = zf.namelist()
                bad = [n for n in znames if os.path.basename(n).lower() in client_core.SENSITIVE_NAMES
                       or n.lower().endswith(".pem")]
                if bad:
                    raise ToolboxError("客户刷写包含敏感文件：%s" % bad)
                rootn = cexp["folder_name"]
                need = [rootn + "/" + client_core.CLIENT_PACKAGE_EXE_NAME,
                        rootn + "/" + client_core.CLIENT_MANIFEST_NAME,
                        rootn + "/" + client_core.CLIENT_INSTRUCTION_NAME,
                        rootn + "/" + client_core.BAVARIAN_DIRNAME + "/" + client_core.BAVARIAN_EXE_NAME]
                for n in need:
                    if n not in znames:
                        raise ToolboxError("客户刷写包缺少文件：%s" % n)
                zf.extractall(os.path.join(td, "client_extracted"))
            cman = client_core.load_client_manifest(os.path.join(td, "client_extracted", rootn))
            if cman["vin"] != "LBV8V5107GMD64354" or len(cman["packages"]) != 1:
                raise ToolboxError("客户刷写包清单校验失败")
            res["checks"]["client_package"] = {
                "size": cexp["size"], "files": len(znames), "package_count": len(cman["packages"]), "ok": True}

            # 3d) 客户刷写包多组件一步生成：原始组件包 + VIN → 自动加密签名 → 客户刷写包
            pkg_dir2 = os.path.join(td, "SelfTestAuto-OTA")
            os.makedirs(pkg_dir2, exist_ok=True)
            Path(pkg_dir2, "manifest.txt").write_text(
                "name=ToolboxAutoTest\nversion=0.0.2\nseq=2\nfile b.txt /tmp/bl_selftest_b.txt 644\npost post.sh\n",
                encoding="utf-8")
            Path(pkg_dir2, "b.txt").write_text("selftest-auto\n", encoding="utf-8")
            Path(pkg_dir2, "post.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            auto_out = os.path.join(td, "client_auto_out")
            aexp = export_client_package_auto(
                component_paths=[pkg_dir, pkg_dir2], bota_paths=[], vin="LBV8V5107GMD64354",
                out_dir=auto_out, pack_data_dir=paths["pack_data_dir"],
                include_channel=True, channel_data_dir=paths["ota_data_dir"])
            if int(aexp.get("generated_count") or 0) != 2 or aexp.get("package_count") != 2:
                raise ToolboxError("客户刷写包多组件自动加密数量校验失败")
            if not aexp.get("channel_included"):
                raise ToolboxError("客户刷写包未包含 1.5.6 完整通道包")
            auto_extract = os.path.join(td, "client_auto_extracted")
            with zipfile.ZipFile(aexp["path"]) as zf:
                anames = zf.namelist()
                abad = [n for n in anames if os.path.basename(n).lower() in client_core.SENSITIVE_NAMES
                        or n.lower().endswith(".pem")]
                if abad:
                    raise ToolboxError("自动生成客户刷写包含敏感文件：%s" % abad)
                zf.extractall(auto_extract)
            aman = client_core.load_client_manifest(os.path.join(auto_extract, aexp["folder_name"]))
            if aman["vin"] != "LBV8V5107GMD64354" or len(aman["packages"]) != 2:
                raise ToolboxError("客户刷写包多组件清单校验失败")
            if not aman.get("channel"):
                raise ToolboxError("客户刷写包清单缺少通道包项")
            chin = inspect_bota_file(aman["channel"]["path"], paths["pack_data_dir"])
            if chin["name"] != client_core.CHANNEL_NAME or chin["version"] != client_core.CHANNEL_VERSION \
                    or chin["vins"] != ["LBV8V5107GMD64354"]:
                raise ToolboxError("1.5.6 完整通道包未正确签名或绑定 VIN")
            for pkg in aman["packages"]:
                pinfo = inspect_bota_file(pkg["path"], paths["pack_data_dir"])
                if pinfo["vins"] != ["LBV8V5107GMD64354"]:
                    raise ToolboxError("自动生成的 .bota 未绑定输入 VIN：%s" % pkg["file"])
            res["checks"]["client_auto"] = {
                "size": aexp["size"], "generated": aexp["generated_count"],
                "package_count": len(aman["packages"]), "channel": True,
                "channel_size": aman["channel"]["size"], "ok": True}

            # 4) 签名服务（临时端口 + 临时 clients/日志）
            import socket
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()
            mgr = SignServiceManager(paths["sign_data_dir"], tmp_clients,
                                     os.path.join(td, "sign.log"), host="127.0.0.1", port=port)
            st = mgr.start()
            health = mgr.probe()
            mgr.stop()
            if st != "owned" or not health or not health.get("ok"):
                raise ToolboxError("签名服务启停校验失败：%s / %s" % (st, health))
            res["checks"]["service"] = {"port": port, "ok": True}
        finally:
            shutil.rmtree(td, ignore_errors=True)
        res["ok"] = True
    except Exception as e:
        import traceback
        res["error"] = "%s: %s\n%s" % (type(e).__name__, e, traceback.format_exc())
    try:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=2)
    except Exception:
        pass
    return 0 if res["ok"] else 1