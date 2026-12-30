# -*- coding: utf-8 -*-
"""BimmerLab 工具箱 · 组件更新发布通道。

职责：
  1. 读取并核验工具箱生成的 .bota 加密包（组件名 / 版本 / Seq / 绑定 VIN）；
  2. 按 VIN 生成/合并更新清单 vin/<VIN>/manifest.json；
  3. 维护网站「组件中心」的组件目录 catalog.json、组件说明与上车效果图 effects/；
  4. 接收客户刷入申请 applications.json，供工具箱审核（通过 / 拒绝）；
  5. 把 .bota、目录、效果图与清单写入更新站点（本地/共享文件夹，或支持 HTTP PUT 的站点）。

安全边界：只上传 .bota 密文包、公开组件信息、效果图和更新/审核清单；不读取、不传输
secret.key、sign_private.pem 等任何密钥文件。VIN 绑定与签名仍由车机端 bota_crypt 强制校验。
"""
import datetime
import hashlib
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SCHEMA = 1
PKG_PREFIX = "packages"
VIN_PREFIX = "vin"
MANIFEST_NAME = "manifest.json"
CATALOG_NAME = "catalog.json"
APPLICATIONS_NAME = "applications.json"
EFFECTS_PREFIX = "effects"
INDEX_PREFIX = "index"
VINS_INDEX_NAME = "vins.json"
SYSTEM_COMPONENTS = ("BimmerLab-OTA-Secure",)
SYSTEM_COMPONENT_INFO = {
    "name": "BimmerLab-OTA-Secure",
    "displayName": "BimmerLab-OTA-Secure 系统通道",
    "version": "1.5.6",
    "seq": 153,
    "system": True,
    "desc": "OTA 1.5.6 完整通道 · 手机升级网页、加密签名校验与组件安装底座",
    "compat": "EVO ID6 主机（F30 / F35 等）",
}
USER_AGENT = "BimmerLab-Toolbox-Publisher/2.7"
HTTP_TIMEOUT = 25
CHANNEL_STABLE = "stable"
CHANNEL_BETA = "beta"
VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")


class PublishError(Exception):
    pass


def _now_iso():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def _clean_vin(vin):
    v = re.sub(r"[^A-Za-z0-9]", "", str(vin or "")).upper()
    return v


def _normalize_channel(channel):
    return CHANNEL_BETA if str(channel or "").strip().lower() == CHANNEL_BETA else CHANNEL_STABLE


def _is_beta_entry(entry):
    return isinstance(entry, dict) and str(entry.get("channel") or "").strip().lower() == CHANNEL_BETA


def _safe_effect_name(filename):
    base = os.path.basename(str(filename or "")).strip() or "effect.jpg"
    stem, ext = os.path.splitext(base)
    ext = ext.lower() if ext.lower() in (".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp") else ".jpg"
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._") or "effect"
    if len(stem) > 48:
        stem = stem[:48]
    return stem + ext


def default_update_site_dir(root=None):
    """默认更新站点目录：组件\\BimmerLab-OTA\\BimmerLab-UpdateSite。"""
    base = Path(root) if root else (Path.home() / "Desktop" / "组件" / "BimmerLab-OTA")
    return base / "BimmerLab-UpdateSite"


def normalize_site(site):
    """返回 (规范化站点, 传输方式 dir/http)。支持 https:// 地址、本地或共享文件夹。"""
    s = str(site or "").strip().strip('"')
    if not s:
        raise PublishError("请先填写更新站点地址或本地文件夹。")
    low = s.lower()
    if low.startswith("file://"):
        parsed = urllib.parse.urlparse(s)
        path = urllib.request.url2pathname(parsed.path or "")
        if parsed.netloc:
            path = "\\\\" + parsed.netloc + path
        if not path.strip():
            raise PublishError("更新站点 file:// 地址无效。")
        return os.path.normpath(path), "dir"
    if low.startswith("http://") or low.startswith("https://"):
        return s.rstrip("/") + "/", "http"
    if re.match(r"^[A-Za-z]:[\\/]", s) or s.startswith("\\\\") or s.startswith("/"):
        return os.path.normpath(s), "dir"
    raise PublishError("更新站点格式不支持：请填写 https:// 地址，或本地/共享文件夹路径（如 D:\\更新站点 或 \\\\NAS\\update）。")


# ---------------------------------------------------------------------------
# 读取 .bota
# ---------------------------------------------------------------------------
def peek_package(path):
    """只读外层明文头（不碰密钥），用于界面显示待发布内容。"""
    try:
        import bota_pack as bp
    except Exception as e:
        raise PublishError("加载 bota_pack 失败：%s" % e)
    p = Path(str(path))
    if not p.is_file():
        raise PublishError("加密包不存在：%s" % p)
    try:
        blob = p.read_bytes()
        outer = bp.parse_outer(blob)
        fields = outer.get("fields") or {}
    except SystemExit as e:
        raise PublishError(str(e) or "不是有效的 .bota 加密包")
    except Exception as e:
        raise PublishError("不是有效的 .bota 加密包：%s" % e)
    name = str(fields.get("name") or "").strip()
    version = str(fields.get("version") or "").strip()
    seq_txt = str(fields.get("seq") or "").strip()
    vins = []
    for v in str(fields.get("vin") or "").split(","):
        v = v.strip().upper()
        if v and v not in vins:
            vins.append(v)
    if not name or not version or not seq_txt:
        raise PublishError("加密包头缺少 name/version/seq：%s" % p.name)
    try:
        seq = int(seq_txt)
    except Exception:
        seq = seq_txt
    return {
        "path": str(p),
        "name": name,
        "version": version,
        "seq": seq,
        "seq_text": seq_txt,
        "vins": vins,
        "size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
    }


def inspect_package(path, pack_data_dir):
    """完整解密验签（本机进行，不上传密钥），确认包真实有效后再发布。"""
    try:
        import toolbox_core as tc
    except Exception as e:
        raise PublishError("加载工具箱内核失败：%s" % e)
    try:
        info = tc.inspect_bota_file(str(path), str(pack_data_dir))
    except Exception as e:
        raise PublishError(str(e) or "加密包校验失败")
    name = str(info.get("name") or "").strip()
    vins = []
    for v in info.get("vins") or []:
        v = str(v).strip().upper()
        if v and v not in vins:
            vins.append(v)
    if not vins:
        raise PublishError("加密包「%s」未绑定 VIN，不能发布为组件更新。" % os.path.basename(str(path)))
    try:
        seq = int(str(info.get("seq")))
    except Exception:
        seq = str(info.get("seq") or "").strip()
    p = Path(str(path))
    return {
        "path": str(p),
        "filename": p.name,
        "name": name,
        "version": str(info.get("version") or "").strip(),
        "seq": seq,
        "vins": vins,
        "size": int(info.get("size") or p.stat().st_size),
        "sha256": str(info.get("sha256") or "").strip().lower(),
    }


def safe_remote_name(desc):
    raw = os.path.basename(str(desc.get("path") or "")) or ("%s-%s.bota" % (desc["name"], desc["version"]))
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._") or "package.bota"
    if not base.lower().endswith(".bota"):
        base += ".bota"
    if len(base) > 96:
        base = base[:91] + ".bota"
    sha = str(desc.get("sha256") or "")
    return ("%s_%s" % (sha[:12], base)) if sha else base


# ---------------------------------------------------------------------------
# 传输层：本地文件夹 / HTTP PUT
# ---------------------------------------------------------------------------

def _catalog_package_protection(catalog):
    """收集 catalog 中正式版/当前测试版仍引用的包路径、sha 前缀与组件版本标识。"""
    refs = set()
    sha_prefixes = set()
    identities = []

    def _clean_rel(v):
        rel = str(v or "").replace("\\", "/").lstrip("/")
        while rel.startswith("./"):
            rel = rel[2:]
        return rel

    def _add_obj(obj):
        if not isinstance(obj, dict):
            return
        for key in ("file", "files"):
            val = obj.get(key)
            if isinstance(val, str):
                rel = _clean_rel(val)
                if rel:
                    refs.add(rel)
            elif isinstance(val, list):
                for item in val:
                    rel = _clean_rel(item)
                    if rel:
                        refs.add(rel)
        sha = str(obj.get("sha256") or "").strip().lower()
        if len(sha) >= 12:
            sha_prefixes.add(sha[:12])
        name = str(obj.get("name") or "").strip()
        ver = str(obj.get("version") or "").strip()
        seq = str(obj.get("seq") or "").strip()
        if name and (ver or seq):
            identities.append((name.lower(), ver.lower(), seq.lower()))

    comps = catalog.get("components") if isinstance(catalog, dict) else None
    if isinstance(comps, dict):
        for cname, comp in comps.items():
            if not isinstance(comp, dict):
                continue
            if not comp.get("name"):
                comp = dict(comp)
                comp["name"] = cname
            _add_obj(comp)
            beta = comp.get("beta")
            if isinstance(beta, dict):
                b = dict(beta)
                b.setdefault("name", cname)
                _add_obj(b)
    return refs, sha_prefixes, identities


def _is_catalog_protected_package(rel, sha_prefixes, identities):
    """判断包是否属于 catalog 中仍应保留的正式版/测试版（含旧版无 files 字段的兜底）。"""
    rel = str(rel or "").replace("\\", "/").lstrip("/")
    base = rel.rsplit("/", 1)[-1]
    low = base.lower()
    raw = low
    if re.match(r"^[0-9a-f]{12}_", low):
        raw = low[13:]
    for pre in sha_prefixes or ():
        if low.startswith(pre + "_"):
            return True
    for name, ver, seq in identities or ():
        if not name or not raw.startswith(name + "-"):
            continue
        if ver and not raw.startswith(name + "-" + ver):
            continue
        if seq:
            token = "-seq%s" % seq
            if token not in raw:
                continue
        return True
    return False


class _DirTransport:
    mode = "dir"

    def __init__(self, root):
        self.root = Path(root)

    def get_bytes(self, rel):
        p = self.root / rel
        if not p.is_file():
            return None
        try:
            return p.read_bytes()
        except Exception as e:
            raise PublishError("读取更新站点文件失败：%s（%s）" % (p, e))

    def get_manifest(self, vin):
        raw = self.get_bytes("%s/%s/%s" % (VIN_PREFIX, vin, MANIFEST_NAME))
        return raw.decode("utf-8", "replace") if raw is not None else None

    def list_manifest_vins(self):
        base = self.root / VIN_PREFIX
        if not base.is_dir():
            return []
        out = []
        try:
            for child in sorted(base.iterdir()):
                if child.is_dir() and (child / MANIFEST_NAME).is_file():
                    out.append(child.name.upper())
        except Exception:
            pass
        return out

    def put_bytes(self, rel, data, content_type):
        target = self.root / rel
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(target.name + ".part")
            tmp.write_bytes(data)
            os.replace(str(tmp), str(target))
        except Exception as e:
            raise PublishError("写入更新站点失败：%s（%s）" % (target, e))

    def prune_unreferenced_packages(self):
        """清理本地更新站点里未被任何 VIN 清单或 catalog 正式版/测试版引用的 packages/*.bota。"""
        referenced = set()
        sha_prefixes = set()
        identities = []
        manifests_checked = 0
        vin_dir = self.root / VIN_PREFIX
        if vin_dir.is_dir():
            for child in sorted(vin_dir.iterdir()):
                mf = child / MANIFEST_NAME
                if not (child.is_dir() and mf.is_file()):
                    continue
                manifests_checked += 1
                try:
                    obj = json.loads(mf.read_text(encoding="utf-8", errors="replace"))
                except Exception:
                    continue
                comps = obj.get("components") if isinstance(obj, dict) else None
                if not isinstance(comps, dict):
                    continue
                for ent in comps.values():
                    if not isinstance(ent, dict):
                        continue
                    rel = str(ent.get("file") or "").replace("\\", "/").lstrip("/")
                    while rel.startswith("./"):
                        rel = rel[2:]
                    if rel:
                        referenced.add(rel)
        cat_path = self.root / CATALOG_NAME
        if cat_path.is_file():
            try:
                cat_obj = json.loads(cat_path.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                cat_obj = {}
            crefs, cshas, cids = _catalog_package_protection(cat_obj)
            referenced.update(crefs)
            sha_prefixes.update(cshas)
            identities.extend(cids)
        pkg_dir = self.root / PKG_PREFIX
        pkg_files = []
        if pkg_dir.is_dir():
            pkg_files = [p for p in sorted(pkg_dir.iterdir())
                         if p.is_file() and p.suffix.lower() == ".bota"]
        deleted = []
        for p in pkg_files:
            rel = "%s/%s" % (PKG_PREFIX, p.name)
            if rel in referenced:
                continue
            if _is_catalog_protected_package(rel, sha_prefixes, identities):
                continue
            try:
                p.unlink()
            except Exception as e:
                raise PublishError("删除旧包失败：%s（%s）" % (rel, e))
            deleted.append(rel)
        return {
            "ok": True,
            "manifests_checked": manifests_checked,
            "packages_total": len(pkg_files),
            "packages_kept": len(pkg_files) - len(deleted),
            "deleted": deleted,
        }


class _HttpTransport:
    mode = "http"

    def __init__(self, base, token="", timeout=HTTP_TIMEOUT):
        self.base = base if base.endswith("/") else (base + "/")
        self.token = str(token or "").strip()
        self.timeout = timeout

    def _url(self, rel):
        return self.base + urllib.parse.quote(rel, safe="/._-~")

    def _headers(self, content_type=None):
        h = {"User-Agent": USER_AGENT, "Cache-Control": "no-cache"}
        if self.token:
            h["Authorization"] = "Bearer " + self.token
        if content_type:
            h["Content-Type"] = content_type
        return h

    def get_bytes(self, rel):
        url = self._url(rel)
        req = urllib.request.Request(url, method="GET", headers=self._headers())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            msg = ""
            try:
                msg = e.read().decode("utf-8", "replace").strip()[:160]
            except Exception:
                pass
            raise PublishError("读取更新站点文件失败（HTTP %d）：%s%s" % (
                e.code, url, (" · " + msg) if msg else ""))
        except urllib.error.URLError as e:
            raise PublishError("连接更新站点失败：%s（%s）" % (url, getattr(e, "reason", e)))
        except Exception as e:
            raise PublishError("读取更新站点文件失败：%s（%s）" % (url, e))

    def get_manifest(self, vin):
        raw = self.get_bytes("%s/%s/%s" % (VIN_PREFIX, vin, MANIFEST_NAME))
        return raw.decode("utf-8", "replace") if raw is not None else None

    def list_manifest_vins(self):
        raw = self.get_bytes("%s/%s" % (INDEX_PREFIX, VINS_INDEX_NAME))
        if raw is None:
            return []
        try:
            obj = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return []
        return sorted({_clean_vin(v) for v in (obj.get("vins") or []) if _clean_vin(v)})

    def put_bytes(self, rel, data, content_type):
        url = self._url(rel)
        req = urllib.request.Request(url, data=data, method="PUT",
                                     headers=self._headers(content_type))
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                code = getattr(r, "status", 200)
                if code < 200 or code >= 300:
                    raise PublishError("上传失败（HTTP %d）：%s" % (code, url))
        except urllib.error.HTTPError as e:
            msg = ""
            try:
                msg = e.read().decode("utf-8", "replace").strip()[:200]
            except Exception:
                pass
            raise PublishError("上传更新文件失败（HTTP %d）：%s%s" % (
                e.code, url, (" · " + msg) if msg else ""))
        except urllib.error.URLError as e:
            raise PublishError("连接更新站点失败：%s（%s）" % (url, getattr(e, "reason", e)))
        except PublishError:
            raise
        except Exception as e:
            raise PublishError("上传更新文件失败：%s（%s）" % (url, e))

    def prune_unreferenced_packages(self):
        """调用更新站点 /api/admin/prune，清理未被任何 VIN 清单引用的旧包。"""
        url = self._url("api/admin/prune")
        headers = self._headers("application/json")
        req = urllib.request.Request(url, data=b"", method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read()
                code = getattr(r, "status", 200)
                if code < 200 or code >= 300:
                    raise PublishError("清理旧包失败（HTTP %d）：%s" % (code, url))
        except urllib.error.HTTPError as e:
            msg = ""
            try:
                msg = e.read().decode("utf-8", "replace").strip()[:200]
            except Exception:
                pass
            raise PublishError("清理旧包失败（HTTP %d）：%s%s" % (
                e.code, url, (" · " + msg) if msg else ""))
        except urllib.error.URLError as e:
            raise PublishError("连接更新站点失败：%s（%s）" % (url, getattr(e, "reason", e)))
        except PublishError:
            raise
        except Exception as e:
            raise PublishError("清理旧包失败：%s（%s）" % (url, e))
        try:
            obj = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            raise PublishError("清理接口返回不是有效 JSON：%s" % url)
        if not isinstance(obj, dict) or not obj.get("ok"):
            msg = (obj or {}).get("msg") if isinstance(obj, dict) else ""
            raise PublishError("清理旧包失败：%s" % (str(msg or "站点返回 ok=false").strip()[:200]))
        return obj


def make_transport(site, token=""):
    norm, mode = normalize_site(site)
    if mode == "dir":
        return _DirTransport(norm), norm, "dir"
    return _HttpTransport(norm, token), norm, "http"


# ---------------------------------------------------------------------------
# 清单合并
# ---------------------------------------------------------------------------
def _load_manifest(raw, vin):
    if raw is None or not str(raw).strip():
        return {"schema": SCHEMA, "vin": vin, "components": {}, "approvals": {}}
    try:
        obj = json.loads(raw)
    except Exception:
        raise PublishError("更新站点上的现有清单不是有效 JSON（VIN %s）；为避免覆盖其他组件的更新记录，已中止发布。" % vin)
    if not isinstance(obj, dict):
        raise PublishError("更新站点上的现有清单格式错误（VIN %s），已中止发布。" % vin)
    comps = obj.get("components")
    if not isinstance(comps, dict):
        comps = {}
    approvals = obj.get("approvals")
    if not isinstance(approvals, dict):
        approvals = {}
    obj["schema"] = SCHEMA
    obj["vin"] = vin
    obj["components"] = comps
    obj["approvals"] = approvals
    return obj


def build_manifest_updates(descriptors, existing_by_vin, note, timestamp, channel=CHANNEL_STABLE):
    """根据包列表和现有清单生成每 VIN 的新清单 dict。

    channel=beta 时清单条目标记为测试版（只写入传入的测试 VIN 清单），
    channel=stable 时标记为正式版（旧清单没有 channel 字段的条目按正式版兼容处理）。
    """
    channel = _normalize_channel(channel)
    out = {}
    for vin in existing_by_vin:
        base = _load_manifest(existing_by_vin[vin], vin)
        comps = dict(base["components"])
        for d in descriptors:
            if vin not in d["vins"]:
                continue
            entry = {
                "name": d["name"],
                "version": d["version"],
                "seq": d["seq"],
                "file": "%s/%s" % (PKG_PREFIX, safe_remote_name(d)),
                "filename": d["filename"],
                "size": d["size"],
                "sha256": d["sha256"],
                "note": note or "",
                "publishedAt": timestamp,
                "channel": channel,
            }
            if channel == CHANNEL_BETA:
                entry["beta"] = True
            comps[d["name"]] = entry
        base["components"] = comps
        base["schema"] = SCHEMA
        base["vin"] = vin
        base["updatedAt"] = timestamp
        out[vin] = base
    return out


def _check_conflicts(descriptors):
    """同一 VIN + 同一组件若出现多个不同包，直接报错，避免发布顺序造成不确定。"""
    seen = {}
    for d in descriptors:
        for vin in d["vins"]:
            key = (vin, d["name"])
            prev = seen.get(key)
            if prev and prev["sha256"] != d["sha256"]:
                raise PublishError(
                    "同一台车（%s）的组件「%s」有 2 个不同的包：%s / %s。\n请先移除旧包，只保留要发布的那一个。" % (
                        vin, d["name"], prev["filename"], d["filename"]))
            seen[key] = d


# ---------------------------------------------------------------------------
# 组件目录 catalog.json / 上车效果图 effects/
# ---------------------------------------------------------------------------
def _empty_catalog():
    return {"schema": SCHEMA, "updatedAt": _now_iso(), "components": {}}


def _load_catalog_tr(transport):
    raw = transport.get_bytes(CATALOG_NAME)
    if not raw:
        return _empty_catalog()
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        raise PublishError("更新站点上的 catalog.json 不是有效 JSON，已中止。")
    if not isinstance(obj, dict):
        raise PublishError("更新站点上的 catalog.json 格式错误，已中止。")
    comps = obj.get("components")
    if not isinstance(comps, dict):
        comps = {}
    effects = obj.get("effects")
    obj["schema"] = SCHEMA
    obj["components"] = comps
    obj["effects"] = effects if isinstance(effects, dict) else {}
    obj.setdefault("updatedAt", _now_iso())
    return obj


def _save_catalog_tr(transport, catalog):
    catalog["schema"] = SCHEMA
    catalog["updatedAt"] = _now_iso()
    body = (json.dumps(catalog, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    transport.put_bytes(CATALOG_NAME, body, "application/json; charset=utf-8")


def load_catalog(site, token=""):
    transport, norm, _mode = make_transport(site, token)
    cat = _load_catalog_tr(transport)
    return cat, norm


def _normalize_beta_testers(raw):
    """规范化 catalog.json 里的测试车辆授权名单。

    兼容旧格式：["VIN..."] 或 [{"vin": "...", "note": "...", "authorizedAt": "..."}]。
    返回 [{"vin", "note", "authorizedAt"}]，保持顺序、去重并校验 VIN。
    """
    out = []
    seen = set()
    for item in raw or []:
        if isinstance(item, str):
            vin = _clean_vin(item)
            note = ""
            at = ""
        elif isinstance(item, dict):
            vin = _clean_vin(item.get("vin"))
            note = str(item.get("note") or "").strip()
            at = str(item.get("authorizedAt") or item.get("authorized_at") or "").strip()
        else:
            continue
        if not vin or not VIN_RE.match(vin) or vin in seen:
            continue
        seen.add(vin)
        out.append({"vin": vin, "note": note[:120], "authorizedAt": at})
    return out


def _effective_beta_testers(catalog):
    """读取 catalog 的测试车辆授权名单；旧版站点无 beta_testers 字段时从已有测试版摘要迁移。"""
    if "beta_testers" in catalog:
        return _normalize_beta_testers(catalog.get("beta_testers"))
    seed = []
    for comp in (catalog.get("components") or {}).values():
        if not isinstance(comp, dict):
            continue
        b = comp.get("beta")
        if isinstance(b, dict):
            for v in b.get("vins") or []:
                if v:
                    seed.append(str(v))
    return _normalize_beta_testers(seed)


def get_beta_testers(site, token=""):
    """读取更新站点 catalog.json 中已授权的测试车辆名单。"""
    transport, norm, _mode = make_transport(site, token)
    cat = _load_catalog_tr(transport)
    return _effective_beta_testers(cat), norm


def _normalize_effects(comp):
    out = []
    for e in comp.get("effects") or []:
        if not isinstance(e, dict):
            continue
        f = str(e.get("file") or "").strip().replace("\\", "/")
        if not f:
            continue
        out.append({
            "id": str(e.get("id") or hashlib.sha256(f.encode("utf-8")).hexdigest()[:12]),
            "name": str(e.get("name") or os.path.basename(f)),
            "file": f,
            "size": int(e.get("size") or 0),
            "addedAt": str(e.get("addedAt") or ""),
        })
    comp["effects"] = out
    return comp


def update_component_info(site, name, display_name=None, desc=None, compat=None,
                          add_effect_paths=None, remove_effect_ids=None,
                          version=None, seq=None, size=None, token=""):
    """保存组件的网站展示信息，并可追加 / 移除「上车效果」图片。"""
    name = str(name or "").strip()
    if not name:
        raise PublishError("缺少组件名称。")
    if name in SYSTEM_COMPONENTS:
        raise PublishError("「%s」是系统 OTA 通道组件，不需要编辑组件信息。" % name)
    transport, norm, mode = make_transport(site, token)
    catalog = _load_catalog_tr(transport)
    comps = catalog["components"]
    comp = comps.get(name)
    if not isinstance(comp, dict):
        comp = {"name": name, "displayName": name, "desc": "", "compat": "", "effects": []}
    comp["name"] = name
    if display_name is not None:
        comp["displayName"] = str(display_name).strip() or name
    else:
        comp.setdefault("displayName", name)
    if desc is not None:
        comp["desc"] = str(desc).strip()
    else:
        comp.setdefault("desc", "")
    if compat is not None:
        comp["compat"] = str(compat).strip()
    else:
        comp.setdefault("compat", "")
    if version is not None:
        comp["version"] = str(version)
    if seq is not None:
        comp["seq"] = seq
    if size is not None:
        comp["size"] = int(size)
    _normalize_effects(comp)

    remove_ids = set(str(x) for x in (remove_effect_ids or []))
    if remove_ids:
        comp["effects"] = [e for e in comp["effects"] if e["id"] not in remove_ids]

    added = []
    for raw in add_effect_paths or []:
        p = Path(str(raw))
        if not p.is_file():
            raise PublishError("找不到上车效果图片：%s" % raw)
        try:
            blob = p.read_bytes()
        except Exception as e:
            raise PublishError("读取上车效果图片失败：%s（%s）" % (p.name, e))
        if len(blob) > 8 * 1024 * 1024:
            raise PublishError("上车效果图片过大（超过 8MB）：%s" % p.name)
        sha = hashlib.sha256(blob).hexdigest()
        eid = sha[:12]
        if any(e["id"] == eid for e in comp["effects"]):
            continue
        rel = "%s/%s_%s" % (EFFECTS_PREFIX, sha[:12], _safe_effect_name(p.name))
        transport.put_bytes(rel, blob, "image/jpeg" if p.suffix.lower() in (".jpg", ".jpeg") else "image/png")
        item = {"id": eid, "name": p.name, "file": rel, "size": len(blob), "addedAt": _now_iso()}
        comp["effects"].append(item)
        added.append(item)
    comps[name] = comp
    _save_catalog_tr(transport, catalog)
    return {"ok": True, "site": norm, "mode": mode, "component": comp,
            "added_effects": added, "catalog": catalog}


def remove_component_effect(site, name, effect_id, token=""):
    return update_component_info(site, name, remove_effect_ids=[effect_id], token=token)


# ---------------------------------------------------------------------------
# 客户刷入申请 applications.json + 审核
# ---------------------------------------------------------------------------
def _empty_applications():
    return {"schema": SCHEMA, "updatedAt": _now_iso(), "items": []}


def _load_applications_tr(transport):
    raw = transport.get_bytes(APPLICATIONS_NAME)
    if not raw:
        return _empty_applications()
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        raise PublishError("更新站点上的 applications.json 不是有效 JSON，已中止。")
    if not isinstance(obj, dict):
        raise PublishError("更新站点上的 applications.json 格式错误，已中止。")
    items = obj.get("items")
    if not isinstance(items, list):
        items = []
    obj["schema"] = SCHEMA
    obj["items"] = items
    obj.setdefault("updatedAt", _now_iso())
    return obj


def _save_applications_tr(transport, apps):
    apps["schema"] = SCHEMA
    apps["updatedAt"] = _now_iso()
    body = (json.dumps(apps, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    transport.put_bytes(APPLICATIONS_NAME, body, "application/json; charset=utf-8")


def load_applications(site, token=""):
    transport, norm, _mode = make_transport(site, token)
    return _load_applications_tr(transport), norm


def submit_application(site, vin, component, note="", token=""):
    """客户在网站提交刷入申请（更新站点服务收到后写入 applications.json）。"""
    v = _clean_vin(vin)
    if not re.match(r"^[A-HJ-NPR-Z0-9]{17}$", v or ""):
        raise PublishError("VIN 格式不正确（必须 17 位，不含 I/O/Q）。")
    name = str(component or "").strip()
    if not name:
        raise PublishError("缺少申请组件名称。")
    if name in SYSTEM_COMPONENTS:
        raise PublishError("系统通道组件无需申请。")
    transport, norm, _mode = make_transport(site, token)
    catalog = _load_catalog_tr(transport)
    comp = catalog["components"].get(name)
    if not isinstance(comp, dict):
        raise PublishError("更新站点组件库里没有「%s」这个组件。" % name)
    apps = _load_applications_tr(transport)
    for it in apps["items"]:
        if _clean_vin(it.get("vin")) != v or str(it.get("component") or "") != name:
            continue
        if str(it.get("status") or "") == "pending":
            raise PublishError("这台车已经申请过「%s」，正在等待技师审核。" % name)
        if str(it.get("status") or "") == "approved":
            raise PublishError("这台车的「%s」已通过审核，可直接在组件中心刷入。" % name)
    item = {
        "id": "app_%d_%s" % (int(time.time() * 1000), os.urandom(2).hex()),
        "vin": v,
        "component": name,
        "version": str(comp.get("version") or ""),
        "seq": comp.get("seq", ""),
        "note": str(note or "").strip()[:300],
        "status": "pending",
        "createdAt": _now_iso(),
        "decidedAt": "",
    }
    apps["items"].append(item)
    _save_applications_tr(transport, apps)
    return {"ok": True, "application": item, "site": norm}


def decide_application(site, app_id, approve, token="", decision_note=""):
    """工具箱审核申请：通过后写入 applications.json 与 vin/<VIN>/manifest.json 的 approvals。"""
    aid = str(app_id or "").strip()
    transport, norm, _mode = make_transport(site, token)
    apps = _load_applications_tr(transport)
    target = None
    for it in apps["items"]:
        if str(it.get("id") or "") == aid:
            target = it
            break
    if target is None:
        raise PublishError("找不到这条刷入申请（可能已被处理）：%s" % aid)
    if str(target.get("status") or "") != "pending":
        raise PublishError("这条申请已经处理过：%s" % target.get("status"))
    vin = _clean_vin(target.get("vin"))
    comp_name = str(target.get("component") or "")
    decision = "approved" if approve else "rejected"
    decided_at = _now_iso()
    target["status"] = decision
    target["decidedAt"] = decided_at
    target["decisionNote"] = str(decision_note or "").strip()[:200]
    _save_applications_tr(transport, apps)

    manifest_updated = False
    has_package = False
    if approve:
        raw_m = transport.get_manifest(vin)
        manifest = _load_manifest(raw_m, vin)
        approvals = manifest.get("approvals")
        if not isinstance(approvals, dict):
            approvals = {}
        approvals[comp_name] = {
            "status": "approved",
            "applicationId": aid,
            "at": decided_at,
            "version": str(target.get("version") or ""),
        }
        manifest["approvals"] = approvals
        manifest["updatedAt"] = decided_at
        has_package = comp_name in (manifest.get("components") or {})
        body = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        transport.put_bytes("%s/%s/%s" % (VIN_PREFIX, vin, MANIFEST_NAME),
                            body, "application/json; charset=utf-8")
        manifest_updated = True
    return {
        "ok": True,
        "application": target,
        "site": norm,
        "manifest_updated": manifest_updated,
        "has_package": has_package,
    }


# ---------------------------------------------------------------------------
# 审核通过：自动匹配本机组件源包 → 生成 VIN 加密包 → 发布到更新站点（v2.3）
# ---------------------------------------------------------------------------
def _seq_int(value):
    try:
        return int(str(value).strip())
    except Exception:
        return None


def _existing_pkg_roots(pkg_roots):
    import toolbox_core as tc
    raw = pkg_roots if isinstance(pkg_roots, (list, tuple, set)) else [pkg_roots]
    raw = list(raw) if raw else [tc.default_pkg_root()]
    out = []
    seen = set()
    for r in raw:
        s = str(r or "").strip().strip('"')
        if not s:
            continue
        p = Path(s).expanduser()
        try:
            if not p.is_dir():
                continue
            k = os.path.normcase(os.path.abspath(str(p)))
        except Exception:
            continue
        if k in seen:
            continue
        seen.add(k)
        out.append(str(p))
    return out


def _scan_component_sources(pkg_roots, component):
    """扫描本机组件包库，返回该组件名的全部源包（不去重版本，不修改文件）。"""
    import toolbox_core as tc
    comp = str(component or "").strip()
    roots = _existing_pkg_roots(pkg_roots)
    matches = []
    seen = set()
    for root in roots:
        try:
            items = tc.find_component_packages(root)
        except Exception:
            continue
        for it in items:
            if str(it.get("name") or "").strip() != comp:
                continue
            src = str(it.get("path") or "")
            k = os.path.normcase(os.path.abspath(src))
            if k in seen:
                continue
            seen.add(k)
            matches.append(dict(it))
    return matches, roots


def _source_priority(it, target_version, target_seq):
    ver = str(it.get("version") or "").strip()
    seq = _seq_int(it.get("seq"))
    exact_ver = bool(target_version) and ver == target_version
    exact_seq = target_seq is not None and seq == target_seq
    if exact_ver and (exact_seq or target_seq is None):
        group = 0
    elif exact_ver:
        group = 1
    elif target_seq is not None and (seq is None or seq < target_seq):
        group = 9  # 低于站点当前版本，不自动降到旧包
    else:
        group = 2
    return (group, -(seq if seq is not None else -1),
            -float(it.get("mtime") or 0.0), 0 if it.get("kind") == "dir" else 1)


def find_component_sources(pkg_roots, component, version="", seq="", limit=5):
    """按组件名在多个组件包库目录里匹配可用源包，返回按优先级排序的候选列表。

    优先级：精确版本+Seq → 精确版本 → 不旧于站点版本的最新包；低于站点 Seq 的旧包不会
    被自动下发，避免审核通过后反而给客户发出旧版本。
    """
    matches, _roots = _scan_component_sources(pkg_roots, component)
    tver = str(version or "").strip()
    tseq = _seq_int(seq) if seq not in (None, "") else None
    ordered = sorted(matches, key=lambda it: _source_priority(it, tver, tseq))
    usable = [it for it in ordered if _source_priority(it, tver, tseq)[0] < 9]
    try:
        lim = max(1, int(limit or 5))
    except Exception:
        lim = 5
    return usable[:lim]


def _generate_vin_bota(candidate, vin, pack_data_dir, out_dir, reuse_existing=True):
    """用本机源包生成绑定单个 VIN 的 .bota（只在本地加密，不上传密钥）。

    若历史出包目录已有同名、同组件/版本/Seq/且本机验签通过的包，且 reuse_existing=True，
    直接复用，避免重复打包；已有同名但内容不一致的包不会被覆盖，自动改用带时间戳的新文件名。
    从更新站点加密母包重签时传 reuse_existing=False，确保按当前母包内容重新生成。
    """
    import toolbox_core as tc
    src = str(candidate.get("path") or "")
    if not src:
        raise PublishError("组件源包路径为空。")
    meta, file_count, total = tc.inspect_package(src)
    name = str(meta.get("name") or "").strip()
    version = str(meta.get("version") or "").strip()
    seq = _seq_int(meta.get("seq"))
    if not name or not version or seq is None:
        raise PublishError("组件源包 manifest.txt 元数据不完整：%s" % src)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    target = out / tc.output_name(meta, [vin])
    reused = False
    if reuse_existing and target.is_file():
        try:
            info = tc.inspect_bota_file(str(target), str(pack_data_dir))
            existing_vins = [str(v).strip().upper() for v in (info.get("vins") or [])]
            if (str(info.get("name") or "").strip() == name
                    and str(info.get("version") or "").strip() == version
                    and _seq_int(info.get("seq")) == seq
                    and existing_vins == [vin]):
                reused = True
        except Exception:
            reused = False
    if reused:
        st = target.stat()
        res = {
            "path": str(target), "size": int(st.st_size),
            "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "name": name, "version": version, "seq": seq, "vins": [vin],
            "reused": True,
        }
    else:
        if target.exists():
            stem = target.stem
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            n = 0
            while True:
                extra = "" if n == 0 else "-%d" % n
                cand = out / ("%s-auto%s%s.bota" % (stem, stamp, extra))
                if not cand.exists():
                    target = cand
                    break
                n += 1
        res = tc.build_bota(src, [vin], str(target), str(pack_data_dir))
        res = dict(res)
        res["path"] = str(Path(res.get("path") or target))
        res["name"] = str(res.get("name") or name).strip()
        res["version"] = str(res.get("version") or version).strip()
        res["seq"] = _seq_int(res.get("seq"))
        if res["seq"] is None:
            res["seq"] = seq
        res["vins"] = [vin]
        res["reused"] = False
    res["source"] = {
        "path": src,
        "kind": str(candidate.get("kind") or ""),
        "name": str(candidate.get("name") or ""),
        "version": str(candidate.get("version") or ""),
        "seq": str(candidate.get("seq") or ""),
        "file_count": int(file_count),
        "total": int(total),
    }
    return res


def _collect_master_bota_candidates(transport, catalog, comp_name, target_version="", target_seq=None):
    """查找更新站点已发布的同组件、同版本/Seq 加密包（任取已发布 VIN 的清单作为来源）。

    返回按优先级排序的候选列表：优先与 catalog 当前 sha256 一致的包，其次按 publishedAt 倒序。
    """
    comp = (catalog.get("components") or {}).get(comp_name)
    if not isinstance(comp, dict):
        comp = {}
    tver = str(target_version or comp.get("version") or "").strip()
    tseq = _seq_int(target_seq if target_seq not in (None, "") else comp.get("seq"))
    cat_sha = str(comp.get("sha256") or "").strip().lower()
    vins = []
    seen_vins = set()

    def add_vin(raw):
        v = _clean_vin(raw)
        if re.match(r"^[A-HJ-NPR-Z0-9]{17}$", v or "") and v not in seen_vins:
            seen_vins.add(v)
            vins.append(v)

    for v in reversed(comp.get("vins") or []):
        add_vin(v)
    try:
        extra = transport.list_manifest_vins() or []
        for v in reversed(extra):
            add_vin(v)
    except Exception:
        pass

    out = []
    seen_files = set()
    for vin in vins:
        try:
            raw = transport.get_manifest(vin)
        except Exception:
            continue
        if not raw:
            continue
        try:
            man = _load_manifest(raw, vin)
        except Exception:
            continue
        ent = (man.get("components") or {}).get(comp_name)
        if not isinstance(ent, dict):
            continue
        rel = str(ent.get("file") or "").replace("\\", "/").strip().lstrip("/")
        if not re.match(r"^packages/[A-Za-z0-9._-]+\.bota$", rel):
            continue
        ent_ver = str(ent.get("version") or "").strip()
        ent_seq = _seq_int(ent.get("seq"))
        if tver and ent_ver != tver:
            continue
        if tseq is not None and ent_seq != tseq:
            continue
        if rel in seen_files:
            continue
        seen_files.add(rel)
        out.append({
            "vin": vin,
            "file": rel,
            "filename": str(ent.get("filename") or os.path.basename(rel)),
            "version": ent_ver,
            "seq": ent_seq,
            "sha256": str(ent.get("sha256") or "").strip().lower(),
            "size": ent.get("size") or 0,
            "publishedAt": str(ent.get("publishedAt") or ""),
            "name": comp_name,
        })
    out.sort(key=lambda it: (1 if (cat_sha and it["sha256"] == cat_sha) else 0,
                             it["publishedAt"], str(it["filename"])), reverse=True)
    return out


def approve_application_and_publish(site, app_id, pack_data_dir, pkg_roots=None, out_dir=None,
                                    token="", decision_note="", progress=None):
    """通过客户刷入申请，并在缺少对应 VIN 加密包时自动生成、发布（v2.3）。

    流程：
      1. 读取 applications.json / catalog.json / vin/<VIN>/manifest.json，确认申请待审核；
      2. 若该 VIN 更新清单已有对应组件包：只写审核通过记录，不重复打包发布；
      3. 若缺少组件包：按组件名+版本+Seq 在本机组件包库匹配未加密源包 → 用本机密钥生成
         绑定该 VIN 的 .bota（输出到历史出包文件夹）→ 调用 publish_packages 发布，并把审核
         通过记录与组件清单一并写入同一份 manifest；
      4. 发布成功后把申请标为 approved；任一步失败申请保持 pending，便于修正后重试。
    安全边界：源包只在本机读取，私钥/共享密钥只由本机 toolbox_core 使用，绝不上传更新站点。
    """
    import toolbox_core as tc

    def emit(pct, text):
        try:
            if progress:
                progress(max(0, min(100, int(pct))), str(text))
        except Exception:
            pass

    aid = str(app_id or "").strip()
    transport, norm, _mode = make_transport(site, token)
    apps = _load_applications_tr(transport)
    target = None
    for it in apps["items"]:
        if str(it.get("id") or "") == aid:
            target = it
            break
    if target is None:
        raise PublishError("找不到这条刷入申请（可能已被处理）：%s" % aid)
    if str(target.get("status") or "") != "pending":
        raise PublishError("这条申请已经处理过：%s" % target.get("status"))
    vin = _clean_vin(target.get("vin"))
    if not re.match(r"^[A-HJ-NPR-Z0-9]{17}$", vin or ""):
        raise PublishError("申请里的 VIN 格式不正确，无法自动绑定加密包：%s" % target.get("vin"))
    comp_name = str(target.get("component") or "").strip()
    if not comp_name:
        raise PublishError("申请缺少组件名称，无法自动生成加密包。")
    if comp_name in SYSTEM_COMPONENTS:
        raise PublishError("「%s」是系统通道组件，不走组件刷入申请。" % comp_name)

    catalog = _load_catalog_tr(transport)
    comp = catalog["components"].get(comp_name)
    if not isinstance(comp, dict):
        comp = {}
    target_version = str(comp.get("version") or target.get("version") or "").strip()
    target_seq = comp.get("seq") if comp.get("seq") not in (None, "") else target.get("seq")
    decided_at = _now_iso()
    note_text = str(decision_note or "").strip()[:200]

    # 1) 该 VIN 已有该组件加密包：只补审核通过记录，不重复生成/发布
    emit(8, "正在检查 VIN %s 的现有组件…" % vin)
    manifest = _load_manifest(transport.get_manifest(vin), vin)
    if comp_name in (manifest.get("components") or {}):
        approvals = manifest.get("approvals")
        if not isinstance(approvals, dict):
            approvals = {}
        approvals[comp_name] = {
            "status": "approved",
            "applicationId": aid,
            "at": decided_at,
            "version": target_version or str(target.get("version") or ""),
        }
        manifest["approvals"] = approvals
        manifest["updatedAt"] = decided_at
        body = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        transport.put_bytes("%s/%s/%s" % (VIN_PREFIX, vin, MANIFEST_NAME),
                            body, "application/json; charset=utf-8")
        target["status"] = "approved"
        target["decidedAt"] = decided_at
        target["decisionNote"] = note_text or "审核通过（站点已有该 VIN 加密包）"
        _save_applications_tr(transport, apps)
        emit(100, "已通过申请（该 VIN 已有组件包）")
        return {
            "ok": True,
            "site": norm,
            "application": target,
            "manifest_updated": True,
            "has_package": True,
            "auto_published": False,
            "auto_status": "already_present",
            "generated": None,
            "source": None,
            "published": None,
            "target_version": target_version,
            "target_seq": target_seq,
        }

    gen = None
    master_info = None
    master_errors = []
    tseq_int = _seq_int(target_seq) if target_seq not in (None, "") else None
    out_path = out_dir or str(tc.default_out_dir())

    # 2) 优先使用更新站点已发布的加密母包：本机解密（忽略原 VIN/签名）→ 按申请 VIN 重新加密签名
    emit(10, "正在查找更新站点已发布的加密母包：%s…" % comp_name)
    masters = _collect_master_bota_candidates(transport, catalog, comp_name, target_version, target_seq)
    if masters:
        emit(12, "找到 %d 个已发布加密母包候选，正在读取…" % len(masters))
        with tempfile.TemporaryDirectory(prefix="bl_master_rebind_") as mtd:
            mroot = Path(mtd)
            for idx, m in enumerate(masters):
                try:
                    blob = transport.get_bytes(m["file"])
                    if not blob:
                        raise PublishError("更新站点上母包文件为空")
                    bota_path = mroot / ("master-%d.bota" % idx)
                    bota_path.write_bytes(blob)
                    loaded = tc.admin_load_source(str(bota_path), str(pack_data_dir))
                    lm = loaded.get("meta") or {}
                    if str(lm.get("name") or "") != comp_name:
                        raise PublishError("母包组件名不一致：%s" % lm.get("name"))
                    if target_version and str(lm.get("version") or "") != str(target_version):
                        raise PublishError("母包版本不一致：%s" % lm.get("version"))
                    if tseq_int is not None and _seq_int(lm.get("seq")) != tseq_int:
                        raise PublishError("母包 Seq 不一致：%s" % lm.get("seq"))
                    emit(22, "已找到加密母包（原绑定 VIN %s），正在按 VIN %s 重新加密签名…" % (m["vin"], vin))
                    plain_root = mroot / ("plain-%d" % idx)
                    plain_root.mkdir()
                    pfiles = loaded.get("files") or {}
                    for fn, data in pfiles.items():
                        if (not fn or fn in (".", "..") or "/" in fn or "\\" in fn
                                or "\x00" in fn):
                            raise PublishError("母包内文件名不合法：%r" % (fn,))
                        (plain_root / fn).write_bytes(data)
                    cand = {
                        "path": str(plain_root),
                        "kind": "site_bota",
                        "name": comp_name,
                        "version": str(lm.get("version") or ""),
                        "seq": str(lm.get("seq") or ""),
                        "file_count": len(pfiles),
                        "total": int(loaded.get("total") or 0),
                    }
                    built = _generate_vin_bota(cand, vin, pack_data_dir, out_path, reuse_existing=False)
                    built["source"] = {
                        "path": "更新站点 %s（原绑定 VIN %s）" % (m["file"], m["vin"]),
                        "kind": "site_bota",
                        "name": comp_name,
                        "version": str(lm.get("version") or ""),
                        "seq": str(lm.get("seq") or ""),
                        "file_count": len(pfiles),
                        "total": int(loaded.get("total") or 0),
                        "master_file": m["file"],
                        "master_vin": m["vin"],
                        "master_sha256": hashlib.sha256(blob).hexdigest(),
                        "decrypt_key": str(loaded.get("used_key") or ""),
                    }
                    built["master"] = dict(m)
                    master_info = dict(m)
                    gen = built
                    break
                except Exception as e:
                    master_errors.append("%s（原 VIN %s）：%s" % (
                        m.get("file") or "?", m.get("vin") or "?", e))

    # 3) 站点没有可用加密母包或母包无法在本机解密：回退匹配本机未加密源包
    if gen is None:
        emit(30, "正在匹配本机组件包：%s…" % comp_name)
        matches, roots = _scan_component_sources(pkg_roots, comp_name)
        ordered = sorted(matches, key=lambda it: _source_priority(it, target_version, tseq_int))
        candidates = [it for it in ordered if _source_priority(it, target_version, tseq_int)[0] < 9][:5]
        if not candidates:
            raw_roots = pkg_roots if isinstance(pkg_roots, (list, tuple, set)) else [pkg_roots]
            raw_roots = [str(r) for r in (raw_roots or []) if str(r or "").strip()] or [str(tc.default_pkg_root())]
            roots_txt = "、".join(raw_roots)
            master_txt = ""
            if master_errors:
                master_txt = "更新站点已有加密母包，但无法在本机解密/重签：\n%s\n" % "\n".join(master_errors[:3])
            if matches:
                local_txt = "、".join("%s v%s Seq %s" % (
                    m.get("name"), m.get("version"), m.get("seq")) for m in matches[:3])
                raise PublishError(
                    "审核未通过（申请保持待审核）：更新站点需要组件「%s」v%s（Seq %s），%s"
                    "本机组件包库里只有不匹配或更旧的源包：%s。\n"
                    "请把对应版本的未加密组件包放入桌面「组件」文件夹后重新点「通过申请」，"
                    "或确认本机有该加密母包对应的解密密钥。"
                    % (comp_name, target_version or "?", target_seq if target_seq not in (None, "") else "?",
                       master_txt, local_txt))
            raise PublishError(
                "审核未通过（申请保持待审核）：更新站点缺少该 VIN 的「%s」加密包，%s"
                "本机组件包库也没有找到对应源包。\n已扫描组件包库：%s\n"
                "请把「%s」未加密组件包（含 manifest.txt 的文件夹或 zip）放进桌面「组件」文件夹后重新点「通过申请」，"
                "或确认本机有已发布加密母包的解密密钥。" % (comp_name, master_txt, roots_txt, comp_name))

        emit(34, "正在生成绑定 VIN 的加密包：%s v%s…" % (comp_name, target_version or ""))
        build_errors = []
        for cand in candidates:
            try:
                gen = _generate_vin_bota(cand, vin, pack_data_dir, out_path)
                break
            except Exception as e:
                build_errors.append("%s：%s" % (os.path.basename(str(cand.get("path") or "")) or "组件包", e))
        if gen is None:
            extra_master = ""
            if master_errors:
                extra_master = "\n更新站点加密母包处理失败：\n%s" % "\n".join(master_errors[:3])
            raise PublishError(
                "审核未通过（申请保持待审核）：找到「%s」源包，但自动生成加密包失败：\n%s%s\n"
                "请检查打包密钥/Pack 工具是否完整后重试。" % (
                    comp_name, "\n".join(build_errors[:4]), extra_master))

    # 4) 发布到更新站点，同时把审核通过记录合并写入同一份 manifest
    if master_info is not None:
        emit(48, "正在发布按 VIN 重签的加密包：%s…" % os.path.basename(gen["path"]))
        pub_note = "审核通过自动下发 · %s v%s · 按 VIN 重签" % (gen["name"], gen["version"])
    else:
        emit(48, "正在发布加密包：%s…" % os.path.basename(gen["path"]))
        pub_note = "审核通过自动下发 · %s v%s" % (gen["name"], gen["version"])

    def _pub_progress(pct, text):
        emit(48 + int(46 * max(0, min(100, int(pct))) / 100.0), text)

    pub = publish_packages(
        [gen["path"]], pub_note, norm, pack_data_dir, token=token,
        progress=_pub_progress,
        approval={
            "vin": vin,
            "component": comp_name,
            "application_id": aid,
            "version": str(gen["version"]),
            "at": decided_at,
        },
    )
    target["status"] = "approved"
    target["decidedAt"] = decided_at
    target["decisionNote"] = note_text or pub_note
    try:
        _save_applications_tr(transport, apps)
    except Exception as e:
        raise PublishError(
            "加密包已发布到更新站点，但审核记录保存失败：%s\n请直接再点一次「通过申请」完成收尾（不会重复打包）。" % e)
    emit(100, "已通过并自动下发给 VIN %s" % vin)
    return {
        "ok": True,
        "site": norm,
        "application": target,
        "manifest_updated": True,
        "has_package": True,
        "auto_published": True,
        "auto_status": "published",
        "generated": gen,
        "source": gen.get("source"),
        "master": master_info,
        "published": pub,
        "target_version": gen["version"],
        "target_seq": gen["seq"],
    }


# ---------------------------------------------------------------------------
# 更新站点总览（工具箱组件总览页 / 网站展示共用）
# ---------------------------------------------------------------------------
def _update_vins_index_tr(transport, new_vins):
    raw = transport.get_bytes("%s/%s" % (INDEX_PREFIX, VINS_INDEX_NAME))
    cur = []
    if raw:
        try:
            obj = json.loads(raw.decode("utf-8", "replace"))
            cur = [str(x).strip().upper() for x in (obj.get("vins") or []) if str(x).strip()]
        except Exception:
            cur = []
    merged = []
    for v in cur + list(new_vins or []):
        vv = _clean_vin(v)
        if vv and vv not in merged:
            merged.append(vv)
    body = json.dumps({"schema": SCHEMA, "vins": merged, "updatedAt": _now_iso()},
                      ensure_ascii=False, indent=2).encode("utf-8")
    transport.put_bytes("%s/%s" % (INDEX_PREFIX, VINS_INDEX_NAME), body, "application/json; charset=utf-8")


def _manifest_component_count(manifests):
    counts = {}
    for m in manifests.values():
        for name in (m.get("components") or {}):
            counts[name] = counts.get(name, 0) + 1
    return counts


def load_site_overview(site, token="", max_http_vins=80):
    """读取站点状态，汇总供工具箱「组件总览」和网站组件中心使用的数据。"""
    transport, norm, mode = make_transport(site, token)
    catalog = _load_catalog_tr(transport)
    apps = _load_applications_tr(transport)
    vins = []
    try:
        for v in transport.list_manifest_vins():
            vv = _clean_vin(v)
            if vv and vv not in vins:
                vins.append(vv)
    except Exception:
        pass
    manifests = {}
    scan = vins if mode == "dir" else vins[:max_http_vins]
    for vin in scan:
        try:
            raw = transport.get_manifest(vin)
            if raw:
                manifests[vin] = _load_manifest(raw, vin)
        except Exception:
            pass
    manifest_counts = _manifest_component_count(manifests)
    pending_counts = {}
    approved_counts = {}
    for it in apps["items"]:
        nm = str(it.get("component") or "")
        st = str(it.get("status") or "")
        if st == "pending":
            pending_counts[nm] = pending_counts.get(nm, 0) + 1
        elif st == "approved":
            approved_counts[nm] = approved_counts.get(nm, 0) + 1

    comps = {}
    for name, c in (catalog.get("components") or {}).items():
        if not isinstance(c, dict):
            continue
        cc = dict(c)
        _normalize_effects(cc)
        cc["name"] = name
        cc.setdefault("displayName", name)
        cc.setdefault("desc", "")
        cc.setdefault("compat", "")
        cc["boundCount"] = int(manifest_counts.get(name, 0))
        cc["pendingCount"] = int(pending_counts.get(name, 0))
        cc["approvedCount"] = int(approved_counts.get(name, 0))
        comps[name] = cc
    # 兼容：历史 VIN 清单里已有但 catalog 尚未登记的组件
    for vin, m in manifests.items():
        for name, e in (m.get("components") or {}).items():
            if name in comps or not isinstance(e, dict):
                continue
            comps[name] = {
                "name": name,
                "displayName": name,
                "version": str(e.get("version") or ""),
                "seq": e.get("seq", ""),
                "size": int(e.get("size") or 0),
                "desc": "",
                "compat": "",
                "effects": [],
                "system": name in SYSTEM_COMPONENTS,
                "publishedAt": str(e.get("publishedAt") or ""),
                "boundCount": int(manifest_counts.get(name, 0)),
                "pendingCount": int(pending_counts.get(name, 0)),
                "approvedCount": int(approved_counts.get(name, 0)),
            }
    items = []
    for it in apps["items"]:
        if not isinstance(it, dict):
            continue
        x = dict(it)
        x["vin"] = _clean_vin(x.get("vin"))
        x["status"] = str(x.get("status") or "pending")
        comp = comps.get(str(x.get("component") or ""), {})
        x["displayName"] = comp.get("displayName") or x.get("component") or ""
        items.append(x)
    items.sort(key=lambda a: (0 if a.get("status") == "pending" else (1 if a.get("status") == "approved" else 2),
                              str(a.get("createdAt") or "")), reverse=False)
    # 同一状态内新申请排前面
    pending = sorted([x for x in items if x.get("status") == "pending"],
                     key=lambda a: str(a.get("createdAt") or ""), reverse=True)
    approved = sorted([x for x in items if x.get("status") == "approved"],
                      key=lambda a: str(a.get("createdAt") or ""), reverse=True)
    rejected = sorted([x for x in items if x.get("status") == "rejected"],
                      key=lambda a: str(a.get("createdAt") or ""), reverse=True)
    items = pending + approved + rejected
    return {
        "ok": True,
        "site": norm,
        "mode": mode,
        "catalog": catalog,
        "components": list(comps.values()),
        "applications": items,
        "pending": len(pending),
        "vins": vins,
        "manifests": manifests,
        "updatedAt": catalog.get("updatedAt") or "",
    }


def public_state(site, vin="", token=""):
    """网站组件中心需要的公开状态：组件目录 + 本车 VIN 清单 / 申请记录。"""
    transport, norm, _mode = make_transport(site, token)
    catalog = _load_catalog_tr(transport)
    v = _clean_vin(vin)
    manifest = _load_manifest("", v) if v else _load_manifest("", "")
    apps = []
    if v:
        try:
            manifest = _load_manifest(transport.get_manifest(v), v)
        except Exception:
            manifest = _load_manifest("", v)
        try:
            all_apps = _load_applications_tr(transport)
            apps = [dict(it) for it in all_apps["items"]
                    if isinstance(it, dict) and _clean_vin(it.get("vin")) == v]
        except Exception:
            apps = []
    comps = []
    for name, c in (catalog.get("components") or {}).items():
        if not isinstance(c, dict):
            continue
        cc = dict(c)
        cc["name"] = name
        _normalize_effects(cc)
        cc.setdefault("displayName", name)
        cc.setdefault("desc", "")
        cc.setdefault("compat", "")
        cc["effects"] = [{
            "id": e["id"], "name": e["name"], "file": e["file"], "size": e["size"],
            "url": e["file"],
        } for e in cc["effects"]]
        comps.append(cc)
    comps.sort(key=lambda x: (0 if x.get("name") in SYSTEM_COMPONENTS else 1,
                              str(x.get("name") or "").lower()))
    return {
        "ok": True,
        "updatedAt": catalog.get("updatedAt") or "",
        "components": comps,
        "manifest": manifest,
        "applications": apps,
        "vin": v,
    }


def publish_packages(package_paths, note, site, pack_data_dir, token="", progress=None, approval=None,
                     cleanup_old=True, channel=CHANNEL_STABLE, approvals=None):
    """发布一个或多个 .bota 到更新站点。

    package_paths：.bota 路径列表（可来自本批生成 / 历史出包）；
    note：更新说明（写入清单）；site：https 地址或本地/共享文件夹；
    progress：回调 (百分比 int, 状态文本)；
    approval：可选审核记录 {vin, component, application_id, version, at}；传入时在写入
              VIN 清单前把审核通过与组件更新记录合并为同一份 manifest 一次写入，避免两次
              写清单在慢速站点/Cloudflare KV 上出现旧值覆盖。
    cleanup_old：发布成功后自动清理站点上未被任何 VIN 清单引用的旧 packages 包（默认开启）；
                 清理失败不影响本次发布结果，失败原因写入返回值的 cleanup 字段。
    channel：stable（正式版，默认）或 beta（测试版，保留 catalog 正式版版本号，只记录测试版信息）。
    返回结果 dict（含 packages / vins / files / site / updated_at / items / cleanup / channel）。
    """
    channel = _normalize_channel(channel)

    def emit(pct, text):
        try:
            if progress:
                progress(max(0, min(100, int(pct))), str(text))
        except Exception:
            pass

    paths = []
    seen_paths = set()
    for p in package_paths or []:
        s = str(p or "").strip()
        if not s:
            continue
        k = os.path.normcase(os.path.abspath(s))
        if k not in seen_paths:
            seen_paths.add(k)
            paths.append(s)
    if not paths:
        raise PublishError("没有待发布的加密包。请先生成加密包，或在历史出包里点选一个 .bota。")

    transport, norm_site, mode = make_transport(site, token)
    emit(2, "正在核验 %d 个加密包…" % len(paths))
    descs = []
    for i, p in enumerate(paths):
        try:
            d = inspect_package(p, pack_data_dir)
        except PublishError:
            raise
        except Exception as e:
            raise PublishError("校验加密包失败：%s（%s）" % (os.path.basename(str(p)), e))
        descs.append(d)
        emit(4 + int(10 * (i + 1) / len(paths)), "已核验 %d/%d：%s %s · Seq %s" % (
            i + 1, len(paths), d["name"], d["version"], d["seq"]))

    _check_conflicts(descs)
    vins = []
    for d in descs:
        for v in d["vins"]:
            if v not in vins:
                vins.append(v)
    if not vins:
        raise PublishError("加密包没有绑定任何 VIN。")

    timestamp = _now_iso()
    remote_files = []
    # 1) 严格按文件内容重新核验 SHA 后上传 packages（全部成功后才写清单）
    emit(16, "正在上传更新包…")
    for i, d in enumerate(descs):
        p = Path(d["path"])
        try:
            blob = p.read_bytes()
        except Exception as e:
            raise PublishError("读取加密包失败：%s（%s）" % (p.name, e))
        if hashlib.sha256(blob).hexdigest() != d["sha256"]:
            raise PublishError("发布前复核发现加密包已变化：%s，请重新生成后再发布。" % p.name)
        rel = "%s/%s" % (PKG_PREFIX, safe_remote_name(d))
        emit(16 + int(52 * i / max(1, len(descs))), "上传更新包 %d/%d：%s" % (
            i + 1, len(descs), p.name))
        transport.put_bytes(rel, blob, "application/octet-stream")
        remote_files.append(rel)
        emit(16 + int(52 * (i + 1) / max(1, len(descs))), "已上传 %d/%d：%s" % (
            i + 1, len(descs), p.name))

    # 2) 逐 VIN 读取旧清单、合并本次组件、写回
    existing = {}
    for i, vin in enumerate(vins):
        emit(70 + int(10 * i / max(1, len(vins))), "读取现有 VIN 清单 %d/%d：%s" % (
            i + 1, len(vins), vin))
        existing[vin] = transport.get_manifest(vin)
    manifests = build_manifest_updates(descs, existing, note.strip(), timestamp, channel=channel)
    approval_items = []
    if isinstance(approval, dict):
        approval_items.append(approval)
    if approvals:
        for ap in approvals:
            if isinstance(ap, dict):
                approval_items.append(ap)
    for ap in approval_items:
        av = _clean_vin(ap.get("vin"))
        ac = str(ap.get("component") or "").strip()
        if av not in manifests or not ac or ac not in (manifests[av].get("components") or {}):
            continue
        approvals_map = manifests[av].get("approvals")
        if not isinstance(approvals_map, dict):
            approvals_map = {}
        old_ap = approvals_map.get(ac) if isinstance(approvals_map.get(ac), dict) else None
        is_beta_ap = bool(ap.get("beta"))
        # 已存在普通审核通过记录时不覆盖，保留原申请信息；只给未通过/测试版授权记录写 beta 授权。
        if is_beta_ap and old_ap and old_ap.get("status") == "approved" and not old_ap.get("beta"):
            continue
        rec = {
            "status": "approved",
            "applicationId": str(ap.get("application_id") or ap.get("applicationId") or ""),
            "at": str(ap.get("at") or timestamp),
            "version": str(ap.get("version") or ""),
        }
        if old_ap and not rec["applicationId"]:
            rec["applicationId"] = str(old_ap.get("applicationId") or "")
        if is_beta_ap:
            rec["beta"] = True
            rec["note"] = str(ap.get("note") or "测试车辆授权")
            if old_ap and old_ap.get("status") in ("pending", "rejected"):
                rec["replacedApproval"] = old_ap
        approvals_map[ac] = rec
        manifests[av]["approvals"] = approvals_map
    # 正式版发布时，清理测试版临时的「授权直接刷入」记录，恢复成普通申请/审核状态；
    # 已安装测试版的车辆仍会凭正式版清单条目正常收到更新。
    if channel == CHANNEL_STABLE:
        dnames = {d["name"] for d in descs}
        for man in manifests.values():
            apps_map = man.get("approvals")
            if not isinstance(apps_map, dict):
                continue
            for nm in list(dnames):
                ap = apps_map.get(nm)
                if isinstance(ap, dict) and ap.get("beta"):
                    prev = ap.get("replacedApproval")
                    if isinstance(prev, dict):
                        apps_map[nm] = prev
                    else:
                        apps_map.pop(nm, None)
    manifest_files = []
    for i, vin in enumerate(vins):
        emit(82 + int(14 * i / max(1, len(vins))), "写入 VIN 更新清单 %d/%d：%s" % (
            i + 1, len(vins), vin))
        rel = "%s/%s/%s" % (VIN_PREFIX, vin, MANIFEST_NAME)
        body = (json.dumps(manifests[vin], ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        transport.put_bytes(rel, body, "application/json; charset=utf-8")
        manifest_files.append(rel)
    # 3) 更新网站组件目录 catalog.json（保留已有组件说明和上车效果图）
    catalog = _load_catalog_tr(transport)
    comps = catalog["components"]
    files_by_comp = {}
    for _d in descs:
        _rel = "%s/%s" % (PKG_PREFIX, safe_remote_name(_d))
        arr = files_by_comp.setdefault(_d["name"], [])
        if _rel not in arr:
            arr.append(_rel)
    for d in descs:
        comp = comps.get(d["name"])
        if not isinstance(comp, dict):
            comp = {"name": d["name"], "displayName": d["name"], "desc": "", "compat": "", "effects": []}
        comp["name"] = d["name"]
        comp.setdefault("displayName", d["name"])
        comp.setdefault("desc", "")
        comp.setdefault("compat", "")
        _normalize_effects(comp)
        if channel == CHANNEL_BETA:
            # 测试版不改 catalog 的正式版版本/Seq/已发布车辆，避免未刷入客户和普通客户看到测试版信息。
            # 仅记录一份 beta 摘要供工具箱/手机后台查看。
            old_beta = comp.get("beta") if isinstance(comp.get("beta"), dict) else {}
            same_beta = (str(old_beta.get("version") or "") == d["version"]
                         and str(old_beta.get("seq")) == str(d["seq"]))
            bvins = set(d["vins"])
            bfiles = list(old_beta.get("files") or []) if same_beta else []
            if same_beta:
                bvins.update(old_beta.get("vins") or [])
            for _rel in files_by_comp.get(d["name"]) or []:
                if _rel not in bfiles:
                    bfiles.append(_rel)
            comp["beta"] = {
                "version": d["version"],
                "seq": d["seq"],
                "size": d["size"],
                "sha256": d["sha256"],
                "publishedAt": timestamp,
                "note": note.strip(),
                "vins": sorted(v for v in bvins if str(v).strip()),
                "files": sorted(bfiles),
            }
            # 记录曾作为测试版目标的车辆：后续即使撤销授权，正式版发布时也能收到正式更新。
            hist = set(str(v).strip().upper() for v in (comp.get("beta_history_vins") or []) if str(v).strip())
            hist.update(d["vins"])
            comp["beta_history_vins"] = sorted(hist)
            old_hseq = _seq_int(comp.get("beta_history_seq"))
            new_dseq = _seq_int(d["seq"])
            if old_hseq is None or new_dseq is None or new_dseq >= old_hseq:
                comp["beta_history_seq"] = d["seq"]
            comps[d["name"]] = comp
            continue
        if d["name"] in SYSTEM_COMPONENTS:
            comp["system"] = True
            if not comp.get("displayName") or comp.get("displayName") == d["name"]:
                comp["displayName"] = "BimmerLab-OTA-Secure 系统通道"
            comp["desc"] = "OTA %s 完整通道 · 手机升级网页、加密签名校验与组件安装底座" % d["version"]
            if not comp.get("compat"):
                comp["compat"] = "EVO ID6 主机（F30 / F35 等）"
        comp["version"] = d["version"]
        comp["seq"] = d["seq"]
        comp["size"] = d["size"]
        comp["sha256"] = d["sha256"]
        comp["files"] = sorted(files_by_comp.get(d["name"]) or [])
        comp["publishedAt"] = timestamp
        comp["vins"] = sorted(set(list(comp.get("vins") or []) + list(d["vins"])))
        # 正式版发布后，清理已转正的测试版标记（仅当正式版 Seq 不低于测试版）
        b = comp.get("beta")
        if isinstance(b, dict):
            bseq = _seq_int(b.get("seq"))
            dseq = _seq_int(d.get("seq"))
            if bseq is None or dseq is None or dseq >= bseq:
                comp.pop("beta", None)
        # 曾作为测试车辆的 VIN 已通过 auto-update 同步/转正后，可清理历史标记；
        # 若正式版 Seq 还低于测试版 Seq，则保留，等后续正式版覆盖时再清。
        hseq = _seq_int(comp.get("beta_history_seq"))
        dseq_now = _seq_int(d.get("seq"))
        if comp.get("beta_history_vins") and (hseq is None or dseq_now is None or dseq_now >= hseq):
            comp.pop("beta_history_vins", None)
            comp.pop("beta_history_seq", None)
        comps[d["name"]] = comp
    _save_catalog_tr(transport, catalog)
    _update_vins_index_tr(transport, vins)
    cleanup = None
    if cleanup_old:
        emit(97, "发布成功，正在自动清理无引用旧包…")
        try:
            cleanup = transport.prune_unreferenced_packages()
            deleted_n = len(cleanup.get("deleted") or [])
            emit(100, "发布完成：%d 个包 → %d 台车 · 已清理旧包 %d 个" % (
                len(descs), len(vins), deleted_n))
        except Exception as e:
            cleanup = {"ok": False, "error": str(e).strip() or "清理旧包失败", "deleted": []}
            emit(100, "发布完成：%d 个包 → %d 台车（旧包清理失败）" % (
                len(descs), len(vins)))
    else:
        emit(100, "发布完成：%d 个包 → %d 台车" % (len(descs), len(vins)))
    return {
        "ok": True,
        "mode": mode,
        "site": norm_site,
        "packages": len(descs),
        "vins": vins,
        "files": remote_files + manifest_files + [CATALOG_NAME, "%s/%s" % (INDEX_PREFIX, VINS_INDEX_NAME)],
        "package_files": remote_files,
        "manifest_files": manifest_files,
        "catalog_file": CATALOG_NAME,
        "updated_at": timestamp,
        "cleanup": cleanup,
        "channel": channel,
        "items": [{
            "name": d["name"], "version": d["version"], "seq": d["seq"],
            "vins": list(d["vins"]), "file": "%s/%s" % (PKG_PREFIX, safe_remote_name(d)),
            "sha256": d["sha256"], "size": d["size"],
        } for d in descs],
    }


def publish_beta_packages(package_paths, note, site, pack_data_dir, token="", test_vins=None,
                          progress=None, out_dir=None, cleanup_old=True):
    """发布测试版：只写入已授权测试车辆的 VIN 清单，不自动同步其他已刷车辆。

    - test_vins 为 None 时读取站点 catalog.json 的 beta_testers 授权名单；
      没有任何已授权测试车辆时直接报错，需先在「测试车辆授权…」中授权；
    - test_vins 显式传入时按传入列表处理（内部授权同步/测试用）；
    - 如果待发布包绑定的不是测试 VIN，会用本机密钥解密源包并为每台测试 VIN 单独重签；
    - 清单条目标记 channel=beta / beta=true，并写入 beta 授权通过记录（未安装测试车也能直接刷入）；
    - 不改 catalog.json 的正式版版本号/Seq/已发布车辆，普通客户与未刷入客户都看不到测试版；
    - 测试稳定后，用同一批包以「正式版」再次发布（publish_packages_with_auto_update），
      会自动同步所有已安装该组件的车辆（含把同 Seq 的 beta 条目转为 stable）以及曾授权的测试车辆。
    """
    import toolbox_core as tc

    def emit(pct, text):
        try:
            if progress:
                progress(max(0, min(100, int(pct))), str(text))
        except Exception:
            pass

    raw_paths = []
    seen_paths = set()
    for p in package_paths or []:
        s = str(p or "").strip()
        if not s:
            continue
        k = os.path.normcase(os.path.abspath(s))
        if k not in seen_paths:
            seen_paths.add(k)
            raw_paths.append(s)
    if not raw_paths:
        raise PublishError("没有待发布的加密包。请先生成加密包，或在历史出包里点选一个 .bota。")

    emit(1, "正在核验测试版加密包…")
    source_descs = []
    for i, p in enumerate(raw_paths):
        try:
            source_descs.append(inspect_package(p, pack_data_dir))
        except PublishError:
            raise
        except Exception as e:
            raise PublishError("校验加密包失败：%s（%s）" % (os.path.basename(str(p)), e))
        emit(2 + int(6 * (i + 1) / len(raw_paths)), "已核验 %d/%d：%s %s · Seq %s" % (
            i + 1, len(raw_paths), source_descs[-1]["name"], source_descs[-1]["version"],
            source_descs[-1]["seq"]))

    target_vins = []
    if test_vins is None:
        transport, _norm0, _mode0 = make_transport(site, token)
        cat0 = _load_catalog_tr(transport)
        testers0 = _effective_beta_testers(cat0)
        target_vins = [t["vin"] for t in testers0]
        if not target_vins:
            raise PublishError(
                "尚未授权任何测试车辆。请先在「更新发包 → 测试车辆授权…」中添加测试车辆 VIN，再发布测试版。")
    else:
        if isinstance(test_vins, str):
            raw_test_vins = re.split(r"[\s,，;；]+", test_vins.strip())
        else:
            raw_test_vins = list(test_vins or [])
        for raw in raw_test_vins:
            v = _clean_vin(raw)
            if not v:
                continue
            if not VIN_RE.match(v):
                raise PublishError("测试车辆 VIN 格式不正确：%s（必须 17 位，不含 I/O/Q）" % str(raw))
            if v not in target_vins:
                target_vins.append(v)
    if not target_vins:
        raise PublishError("测试版至少需要一台已授权测试车辆 VIN。")

    emit(9, "正在准备测试车辆专属加密包（%d 台）…" % len(target_vins))
    built_paths = []
    prepared = []
    rebound_failed = []
    out_path = out_dir or str(tc.default_out_dir())
    total_jobs = max(1, len(source_descs) * len(target_vins))
    done_jobs = 0
    with tempfile.TemporaryDirectory(prefix="bl_beta_pub_") as td:
        plain_cache = {}
        for d in source_descs:
            src = d["path"]
            for vin in target_vins:
                done_jobs += 1
                try:
                    if len(d.get("vins") or []) == 1 and _clean_vin((d.get("vins") or [""])[0]) == vin:
                        use_path = src
                    else:
                        cache_key = os.path.normcase(os.path.abspath(src))
                        if cache_key not in plain_cache:
                            loaded = tc.admin_load_source(src, str(pack_data_dir))
                            lm = loaded.get("meta") or {}
                            if (str(lm.get("name") or "") != d["name"]
                                    or str(lm.get("version") or "") != str(d["version"])
                                    or str(lm.get("seq") or "") != str(d["seq"])):
                                raise PublishError("源加密包元数据不一致")
                            proot = Path(td) / ("plain-%d" % len(plain_cache))
                            proot.mkdir(parents=True, exist_ok=True)
                            pfiles = loaded.get("files") or {}
                            for fn, data in pfiles.items():
                                if (not fn or fn in (".", "..") or "/" in fn or "\\" in fn
                                        or ":" in fn or "\x00" in fn):
                                    raise PublishError("源包内文件名不合法：%r" % (fn,))
                                (proot / fn).write_bytes(data)
                            plain_cache[cache_key] = (str(proot), pfiles, loaded)
                        proot_s, pfiles, loaded = plain_cache[cache_key]
                        cand = {
                            "path": proot_s,
                            "kind": "site_bota",
                            "name": d["name"],
                            "version": d["version"],
                            "seq": str(d["seq"]),
                            "file_count": len(pfiles),
                            "total": int(loaded.get("total") or 0),
                        }
                        built = _generate_vin_bota(cand, vin, pack_data_dir, out_path, reuse_existing=False)
                        use_path = built["path"]
                    built_paths.append(use_path)
                    prepared.append({
                        "component": d["name"],
                        "version": str(d["version"]),
                        "seq": d["seq"],
                        "vin": vin,
                        "path": use_path,
                    })
                except Exception as e:
                    rebound_failed.append({
                        "component": d["name"], "vin": vin,
                        "error": str(e).strip() or "测试版加密包准备失败",
                    })
                    emit(9 + int(20 * done_jobs / total_jobs),
                         "测试车辆 %s 准备失败：%s" % (vin, str(e).strip()[:40]))
                    continue
                emit(9 + int(20 * done_jobs / total_jobs),
                     "测试车辆 %s 已准备：%s v%s" % (vin, d["name"], d["version"]))

    if rebound_failed:
        msg = "；".join("%s %s：%s" % (x["vin"], x["component"], x["error"]) for x in rebound_failed[:3])
        raise PublishError("测试版准备失败，未发布任何测试清单。%s" % msg)
    if not built_paths:
        raise PublishError("没有可发布的测试版加密包。")

    def _pub_progress(pct, text):
        emit(30 + int(70 * max(0, min(100, int(pct))) / 100.0), text)

    beta_approvals = []
    for d in source_descs:
        for vin in target_vins:
            beta_approvals.append({
                "vin": vin,
                "component": d["name"],
                "version": str(d["version"]),
                "beta": True,
                "note": "测试车辆授权 · 可直接刷入测试版",
            })
    res = publish_packages(built_paths, note, site, pack_data_dir, token=token,
                           progress=_pub_progress, cleanup_old=cleanup_old, channel=CHANNEL_BETA,
                           approvals=beta_approvals)
    out = dict(res)
    out["channel"] = CHANNEL_BETA
    out["beta_vins"] = target_vins
    out["requested_test_vins"] = target_vins
    out["prepared"] = prepared
    out["auto_rebound"] = []
    out["auto_rebound_failed"] = []
    out["primary_items"] = list(res.get("items") or [])
    return out


def update_beta_testers(site, add_vins=None, remove_vins=None, note="", token="",
                        pack_data_dir=None, out_dir=None, cleanup_old=True, progress=None):
    """授权 / 撤销测试车辆，并把当前正在测试的测试版同步给新增测试车辆。

    - 授权名单保存在更新站点 catalog.json 的 beta_testers 字段；
    - 撤销时：从该 VIN 的清单移除测试版组件条目与测试版授权的 approves 记录，
      其他正式版条目不受影响；站点包清理后释放空间；
    - 新增时：自动查找当前正在测试的组件测试版包，为新增测试车辆重签并写入其清单，
      新授权车辆可立即在车机升级网页看到并刷入测试版；
    - 撤销授权的车辆下次发布正式版时仍会收到正式版更新（曾作为测试车辆的历史会保留到正式版发布）。
    """
    import toolbox_core as tc

    def emit(pct, text):
        try:
            if progress:
                progress(max(0, min(100, int(pct))), str(text))
        except Exception:
            pass

    def parse_vins(raw):
        if raw is None:
            return []
        if isinstance(raw, str):
            tokens = re.split(r"[\s,，;；]+", raw.strip())
        else:
            tokens = list(raw or [])
        out = []
        for tok in tokens:
            s = str(tok or "").strip()
            if not s:
                continue
            v = _clean_vin(s)
            if not VIN_RE.match(v):
                raise PublishError("测试车辆 VIN 格式不正确：%s（必须 17 位，不含 I/O/Q）" % s)
            if v not in out:
                out.append(v)
        return out

    add_list = parse_vins(add_vins)
    remove_list = parse_vins(remove_vins)
    now = _now_iso()
    transport, norm, _mode = make_transport(site, token)
    catalog = _load_catalog_tr(transport)
    current = _effective_beta_testers(catalog)
    cur_by_vin = {t["vin"]: t for t in current}
    existing_set = set(cur_by_vin.keys())

    added = [v for v in add_list if v not in existing_set]
    removed = [v for v in remove_list if v in existing_set]
    if not added and not removed and "beta_testers" in catalog and \
            _normalize_beta_testers(catalog.get("beta_testers")) == current:
        return {
            "ok": True, "site": norm, "testers": current,
            "added": [], "removed": [], "synced_components": [],
            "sync_errors": [], "changed": False, "cleanup": None,
        }

    for v in removed:
        cur_by_vin.pop(v, None)
    for v in added:
        cur_by_vin[v] = {"vin": v, "note": str(note or "").strip()[:120], "authorizedAt": now}
    new_testers = list(cur_by_vin.values())
    new_auth_set = {t["vin"] for t in new_testers}

    comps = catalog.get("components") or {}
    active_before = {}
    for name, comp in comps.items():
        if isinstance(comp, dict) and isinstance(comp.get("beta"), dict):
            b = comp["beta"]
            if b.get("version") or b.get("seq") is not None:
                active_before[name] = dict(b)

    sync_errors = []
    synced_components = []
    cleanup_res = None
    removed_manifest_count = 0
    with tempfile.TemporaryDirectory(prefix="bl_beta_auth_") as td:
        tmp_root = Path(td)
        # 1) 若新增测试车且存在在测组件：先从现有测试车辆清单找到测试版加密包并下载到临时目录
        beta_sources = {}
        if added and active_before:
            emit(4, "正在查找当前测试版加密包…")
            try:
                all_vins = transport.list_manifest_vins() or []
            except Exception as e:
                all_vins = []
                sync_errors.append("读取车辆索引失败：%s" % e)
            for i, v in enumerate(all_vins):
                if len(beta_sources) >= len(active_before):
                    break
                try:
                    raw = transport.get_manifest(v)
                    if raw is None:
                        continue
                    man = _load_manifest(raw, v)
                except Exception:
                    continue
                mcomps = man.get("components") or {}
                for name, b in active_before.items():
                    if name in beta_sources:
                        continue
                    ent = mcomps.get(name)
                    if not isinstance(ent, dict) or not _is_beta_entry(ent):
                        continue
                    if str(ent.get("version") or "") != str(b.get("version") or ""):
                        continue
                    if _seq_int(ent.get("seq")) != _seq_int(b.get("seq")):
                        continue
                    rel = str(ent.get("file") or "").replace("\\", "/").lstrip("/")
                    if not rel:
                        continue
                    try:
                        blob = transport.get_bytes(rel)
                        if not blob:
                            continue
                        p = tmp_root / ("%s.bota" % re.sub(r"[^A-Za-z0-9._-]+", "_", name))
                        p.write_bytes(blob)
                        beta_sources[name] = str(p)
                    except Exception as e:
                        sync_errors.append("%s 测试版源包读取失败：%s" % (name, e))
                if all_vins:
                    emit(4 + int(10 * (i + 1) / len(all_vins)),
                         "正在检查测试版源包 %d/%d…" % (i + 1, len(all_vins)))
            for name in active_before:
                if name not in beta_sources:
                    sync_errors.append("%s：未找到可用的测试版加密包，新增测试车需重新发布测试版" % name)

        # 2) 撤销：清理被撤销 VIN 清单中的测试版条目和测试版授权记录
        for v in removed:
            try:
                raw = transport.get_manifest(v)
                if raw is None:
                    continue
                man = _load_manifest(raw, v)
                changed = False
                mcomps = man.get("components") or {}
                for name, ent in list(mcomps.items()):
                    if isinstance(ent, dict) and _is_beta_entry(ent):
                        mcomps.pop(name, None)
                        changed = True
                mapps = man.get("approvals") or {}
                for name, ap in list(mapps.items()):
                    if isinstance(ap, dict) and ap.get("beta"):
                        prev = ap.get("replacedApproval")
                        if isinstance(prev, dict):
                            mapps[name] = prev
                        else:
                            mapps.pop(name, None)
                        changed = True
                if changed:
                    man["components"] = mcomps
                    man["approvals"] = mapps
                    body = (json.dumps(man, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                    transport.put_bytes("%s/%s/%s" % (VIN_PREFIX, v, MANIFEST_NAME), body,
                                        "application/json; charset=utf-8")
                    removed_manifest_count += 1
            except Exception as e:
                sync_errors.append("%s 撤销清理失败：%s" % (v, e))

        # 3) 更新在测组件的 beta.vins；没有剩余测试车辆且没有新增可重发时，移除 beta 标记
        for name, b in active_before.items():
            comp = comps.get(name)
            if not isinstance(comp, dict) or not isinstance(comp.get("beta"), dict):
                continue
            rem = sorted({_clean_vin(v) for v in (b.get("vins") or []) if _clean_vin(v) in new_auth_set})
            if rem:
                comp["beta"]["vins"] = rem
            elif added and name in beta_sources:
                comp["beta"]["vins"] = []
            else:
                comp.pop("beta", None)

        # 4) 保存授权名单
        catalog["beta_testers"] = new_testers
        _save_catalog_tr(transport, catalog)
        emit(18, "测试车辆授权名单已保存（%d 台）" % len(new_testers))

        # 5) 新增：为新增测试车辆重签并发布当前在测的测试版（每个组件一次）
        if added and active_before:
            todo = [(name, b) for name, b in active_before.items()
                    if name in beta_sources and isinstance(comps.get(name), dict)
                    and comps.get(name).get("beta") is not None]
            for idx, (name, b) in enumerate(todo):
                comp = comps[name]
                bnote = str(b.get("note") or "").strip() or ("测试版 · %s" % name)

                def _prog(pct, text, _idx=idx, _n=max(1, len(todo))):
                    emit(20 + int(70 * ((_idx + max(0, min(100, int(pct))) / 100.0) / _n)), text)

                try:
                    emit(20 + int(70 * idx / max(1, len(todo))),
                         "正在把测试版「%s」同步给新增测试车…" % name)
                    pub = publish_beta_packages(
                        [beta_sources[name]], bnote, norm, pack_data_dir or str(tc.get_paths()["pack_data_dir"]),
                        token=token, test_vins=added, out_dir=out_dir,
                        progress=_prog, cleanup_old=False)
                    synced_components.append({
                        "component": name, "version": str(b.get("version") or ""),
                        "seq": b.get("seq"), "vins": list(added),
                    })
                except Exception as e:
                    sync_errors.append("%s：同步新增测试车失败：%s" % (name, str(e).strip() or "未知错误"))
            # 发布失败后尽量撤掉空的 beta 标记
            for name, b in active_before.items():
                comp = comps.get(name)
                if isinstance(comp, dict) and isinstance(comp.get("beta"), dict) \
                        and not (comp["beta"].get("vins") or []):
                    if not any(x["component"] == name for x in synced_components):
                        comp.pop("beta", None)
            try:
                catalog = _load_catalog_tr(transport)
                cat_changed = False
                for name, b in active_before.items():
                    comp_live = comps.get(name)
                    if isinstance(comp_live, dict) and isinstance(comp_live.get("beta"), dict) \
                            and not (comp_live["beta"].get("vins") or []):
                        if not any(x["component"] == name for x in synced_components):
                            comp_live.pop("beta", None)
                            cat_changed = True
                if "beta_testers" not in catalog or _normalize_beta_testers(catalog.get("beta_testers")) != new_testers:
                    catalog["beta_testers"] = new_testers
                    cat_changed = True
                if cat_changed:
                    _save_catalog_tr(transport, catalog)
            except Exception:
                pass

        if cleanup_old:
            emit(94, "正在清理测试车辆撤销后无引用的旧包…")
            try:
                cleanup_res = transport.prune_unreferenced_packages()
            except Exception as e:
                cleanup_res = {"ok": False, "error": str(e).strip() or "清理旧包失败", "deleted": []}

    emit(100, "测试车辆授权已更新：新增 %d 台，撤销 %d 台" % (len(added), len(removed)))
    return {
        "ok": True,
        "site": norm,
        "testers": new_testers,
        "added": added,
        "removed": removed,
        "synced_components": synced_components,
        "removed_manifests": removed_manifest_count,
        "sync_errors": sync_errors,
        "cleanup": cleanup_res,
        "changed": True,
    }


def _manifest_installed_newer(d, ent, channel=CHANNEL_STABLE):
    """站点清单里的旧记录是否需要更新为新包（按 Seq，其次版本号判断，绝不降级）。

    channel=stable 时，如果站点条目是同版本同 Seq 的测试版（channel=beta），
    视为需要更新，以便正式版把测试版条目转为正式版。
    """
    channel = _normalize_channel(channel)
    old_seq = _seq_int(ent.get("seq"))
    new_seq = _seq_int(d.get("seq"))
    old_ver = str(ent.get("version") or "").strip()
    new_ver = str(d.get("version") or "").strip()
    if new_seq is not None and old_seq is not None:
        if new_seq != old_seq:
            return new_seq > old_seq
        if channel == CHANNEL_STABLE and _is_beta_entry(ent) and new_ver == old_ver:
            return True
        return False
    return bool(new_ver and new_ver != old_ver)


def publish_packages_with_auto_update(package_paths, note, site, pack_data_dir, token="",
                                      progress=None, approval=None, out_dir=None,
                                      channel=CHANNEL_STABLE):
    """发布加密包，并自动同步站点清单里已安装该组件旧版本的其他车辆（v2.6）。

    背景：检测更新只看各 VIN 自己的 vin/<VIN>/manifest.json。技师通常只用自己的 VIN 发布一个母包，
    其他曾装过旧版本的 VIN 清单不会变化，网站就检测不到新版。
    本函数在发布前扫描站点全部 VIN 清单：凡是已有同组件、且旧 Seq/版本低于本次新包的 VIN，
    用本机密钥解密母包 → 按该 VIN 重新加密签名（输出到历史出包文件夹）→ 与母包一起发布，
    从而这些车辆刷新网站即可看到「可更新」。

    只同步站点清单里确实已有该组件的 VIN，不会给未刷入车辆预发加密包；私钥/secret.key 只在本机使用。
    单台重签失败不阻塞主包发布，失败项在返回值 auto_rebound_failed 中列出，可稍后重新发布重试。
    """
    import toolbox_core as tc
    channel = _normalize_channel(channel)

    def emit(pct, text):
        try:
            if progress:
                progress(max(0, min(100, int(pct))), str(text))
        except Exception:
            pass

    raw_paths = []
    seen_paths = set()
    for p in package_paths or []:
        s = str(p or "").strip()
        if not s:
            continue
        k = os.path.normcase(os.path.abspath(s))
        if k not in seen_paths:
            seen_paths.add(k)
            raw_paths.append(s)
    if not raw_paths:
        raise PublishError("没有待发布的加密包。请先生成加密包，或在历史出包里点选一个 .bota。")

    transport, norm, _mode = make_transport(site, token)
    emit(1, "正在核验待发布加密包…")
    primary_descs = []
    for i, p in enumerate(raw_paths):
        try:
            primary_descs.append(inspect_package(p, pack_data_dir))
        except PublishError:
            raise
        except Exception as e:
            raise PublishError("校验加密包失败：%s（%s）" % (os.path.basename(str(p)), e))
        emit(2 + int(6 * (i + 1) / len(raw_paths)), "已核验 %d/%d：%s %s · Seq %s" % (
            i + 1, len(raw_paths), primary_descs[-1]["name"], primary_descs[-1]["version"],
            primary_descs[-1]["seq"]))

    primary_vins = set()
    covered_primary = set()
    for d in primary_descs:
        for pv in (d.get("vins") or []):
            primary_vins.add(pv)
            covered_primary.add((d["name"], pv))

    targets = []  # (desc, vin, old_version, old_seq)
    seen_targets = set()
    scan_errors = []
    all_vins = []
    try:
        all_vins = transport.list_manifest_vins() or []
    except Exception as e:
        scan_errors.append("读取站点车辆索引失败：%s" % e)
    emit(9, "正在扫描站点车辆与已安装版本（共 %d 台）…" % len(all_vins))
    for i, vin in enumerate(all_vins):
        v = _clean_vin(vin)
        if not v:
            continue
        try:
            raw = transport.get_manifest(v)
            if raw is None:
                continue
            man = _load_manifest(raw, v)
        except Exception as e:
            scan_errors.append("%s：%s" % (v, e))
            continue
        for d in primary_descs:
            key = (d["name"], v)
            if key in seen_targets or key in covered_primary:
                continue
            ent = (man.get("components") or {}).get(d["name"])
            if not isinstance(ent, dict):
                # 系统 OTA 通道：站点里登记过的车辆默认都有通道，即使清单还没登记过通道条目，
                # 也为它生成当前版本的 VIN 专属加密包，让车机页面能收到通道更新。
                if d["name"] in SYSTEM_COMPONENTS:
                    targets.append((d, v, "", None))
                    seen_targets.add(key)
                continue
            if not _manifest_installed_newer(d, ent, channel=channel):
                continue
            targets.append((d, v, str(ent.get("version") or "").strip(), _seq_int(ent.get("seq"))))
            seen_targets.add(key)
        if all_vins:
            emit(9 + int(11 * (i + 1) / len(all_vins)),
                 "正在扫描已安装车辆 %d/%d：%s…" % (i + 1, len(all_vins), v))

    # 曾作为测试车辆但已撤销授权的 VIN：正式版发布时也要让它们收到正式更新
    # （测试版清单条目已撤销移除，这里从 catalog 的 beta_history_vins 补回候选）。
    try:
        cat_scan = _load_catalog_tr(transport)
        hist_map = {}
        for nm, comp in (cat_scan.get("components") or {}).items():
            if isinstance(comp, dict):
                hv = [_clean_vin(x) for x in (comp.get("beta_history_vins") or []) if _clean_vin(x)]
                if hv:
                    hist_map[nm] = hv
        for d in primary_descs:
            for hv in hist_map.get(d["name"]) or []:
                key = (d["name"], hv)
                if key in seen_targets or key in covered_primary:
                    continue
                ent = None
                try:
                    raw_h = transport.get_manifest(hv)
                    if raw_h:
                        man_h = _load_manifest(raw_h, hv)
                        ent = (man_h.get("components") or {}).get(d["name"])
                except Exception as e:
                    scan_errors.append("%s：%s" % (hv, e))
                    continue
                if isinstance(ent, dict) and not _manifest_installed_newer(d, ent, channel=channel):
                    seen_targets.add(key)
                    continue
                old_ver = str(ent.get("version") or "").strip() if isinstance(ent, dict) else "测试版"
                old_seq = _seq_int(ent.get("seq")) if isinstance(ent, dict) else None
                targets.append((d, hv, old_ver, old_seq))
                seen_targets.add(key)
    except Exception as e:
        scan_errors.append("读取测试车辆历史失败：%s" % e)

    extra_paths = []
    rebounds = []
    rebound_failed = []
    if targets:
        out_path = out_dir or str(tc.default_out_dir())
        emit(21, "发现 %d 台已安装旧版本车辆，正在按 VIN 重新加密签名…" % len(targets))
        with tempfile.TemporaryDirectory(prefix="bl_auto_update_") as td:
            plain_cache = {}
            for idx, (d, vin, old_ver, old_seq) in enumerate(targets):
                try:
                    cache_key = os.path.normcase(os.path.abspath(d["path"]))
                    if cache_key not in plain_cache:
                        loaded = tc.admin_load_source(d["path"], str(pack_data_dir))
                        lm = loaded.get("meta") or {}
                        if (str(lm.get("name") or "") != d["name"]
                                or str(lm.get("version") or "") != d["version"]):
                            raise PublishError("源加密包元数据不一致")
                        proot = Path(td) / ("plain-%d" % len(plain_cache))
                        proot.mkdir(parents=True, exist_ok=True)
                        pfiles = loaded.get("files") or {}
                        for fn, data in pfiles.items():
                            if (not fn or fn in (".", "..") or "/" in fn or "\\" in fn
                                    or ":" in fn or "\x00" in fn):
                                raise PublishError("源包内文件名不合法：%r" % (fn,))
                            (proot / fn).write_bytes(data)
                        plain_cache[cache_key] = (str(proot), pfiles, loaded)
                    proot_s, pfiles, loaded = plain_cache[cache_key]
                    cand = {
                        "path": proot_s,
                        "kind": "site_bota",
                        "name": d["name"],
                        "version": d["version"],
                        "seq": str(d["seq"]),
                        "file_count": len(pfiles),
                        "total": int(loaded.get("total") or 0),
                    }
                    built = _generate_vin_bota(cand, vin, pack_data_dir, out_path, reuse_existing=False)
                    extra_paths.append(built["path"])
                    rebounds.append({
                        "component": d["name"],
                        "vin": vin,
                        "from_version": old_ver,
                        "from_seq": old_seq,
                        "to_version": built["version"],
                        "to_seq": built["seq"],
                        "path": built["path"],
                        "sha256": built["sha256"],
                    })
                    emit(21 + int(9 * (idx + 1) / len(targets)),
                         "已按 VIN %s 重签（%s → %s）" % (
                             vin, old_ver or "旧版", built["version"]))
                except Exception as e:
                    rebound_failed.append({
                        "component": d["name"],
                        "vin": vin,
                        "error": str(e).strip() or "重签失败",
                    })
                    emit(21 + int(9 * (idx + 1) / len(targets)),
                         "VIN %s 重签失败：%s" % (vin, str(e).strip()[:40]))

    all_paths = raw_paths + extra_paths

    def _pub_progress(pct, text):
        emit(30 + int(70 * max(0, min(100, int(pct))) / 100.0), text)

    res = publish_packages(all_paths, note, norm, pack_data_dir, token=token,
                           progress=_pub_progress, approval=approval, channel=channel)
    out = dict(res)
    n_primary = len(primary_descs)
    out["primary_items"] = list(res.get("items") or [])[:n_primary]
    out["requested_vins"] = [v for d in primary_descs for v in (d.get("vins") or [])]
    out["auto_rebound"] = rebounds
    out["auto_rebound_failed"] = rebound_failed
    out["scan_errors"] = scan_errors
    out["channel"] = channel
    return out