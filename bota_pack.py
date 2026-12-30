#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bimmer Lab OTA 加密签名包打包工具（PC 端）

用法:
  python3 bota_pack.py keygen [-o secret.key]
  python3 bota_pack.py sign-keygen [-o sign_private.pem] [--public sign_public.pem] [--force]
  python3 bota_pack.py pack <组件包目录或.zip> -k secret.key [-s sign_private.pem] [--vin VIN] [-o 输出.bota]
  python3 bota_pack.py info <包.bota>
  python3 bota_pack.py unpack <包.bota> -k secret.key [-p sign_public.pem] [-o 输出目录]

安全格式（1.4.5 起强制）：
  - 外层：BOTAENC1，AES-256-GCM 用全车共用 secret.key 加密
  - 外层 meta 追加 sigalg=ecdsa-p256-sha256 与 sig=<hex>
  - 签名内容 = "BIMMERLAB-BOTA-SIGN-V1\\n" + name/version/seq/[vin] + "\\n" + 明文 payload
  - 私钥只放 PC；车机 bota_crypt 只内置公钥验签。拿不到私钥就无法修改 VIN 或内容后重新签名。
需要: pip install cryptography
"""
import argparse
import os
import re
import struct
import sys
import zipfile

MAGIC = b"BOTAENC1"
INNER_MAGIC = b"BOTAPKG2"
MAX_FILES = 256
MAX_NAME = 64
MAX_PATH = 255
TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
MODE_RE = re.compile(r"^[0-7]{1,4}$")
VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")

SIGN_CONTEXT = b"BIMMERLAB-BOTA-SIGN-V1\n"
SIGN_ALG = "ecdsa-p256-sha256"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SIGN_KEY = os.path.join(HERE, "sign_private.pem")
DEFAULT_PUB_KEY = os.path.join(HERE, "sign_public.pem")


def die(msg, code=1):
    print("ERROR: " + msg, file=sys.stderr)
    sys.exit(code)


def load_aead():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except Exception:
        die("缺少 cryptography 库，请先执行: pip install cryptography")


def load_sign_private(path):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except Exception:
        die("缺少 cryptography 库，请先执行: pip install cryptography")
    try:
        raw = open(path, "rb").read()
    except OSError as e:
        die("读取签名私钥失败: %s\n请确认 sign_private.pem 与 bota_pack.py 放在同一文件夹，或用 -s 指定" % e)
    try:
        key = serialization.load_pem_private_key(raw, password=None)
    except Exception as e:
        die("签名私钥格式无效: %s" % e)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        die("签名私钥必须是 ECDSA P-256 (prime256v1) 私钥")
    return key


def load_sign_public(path):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except Exception:
        die("缺少 cryptography 库，请先执行: pip install cryptography")
    try:
        raw = open(path, "rb").read()
    except OSError as e:
        die("读取签名公钥失败: %s\n请确认 sign_public.pem 与 bota_pack.py 放在同一文件夹，或用 -p 指定" % e)
    try:
        key = serialization.load_pem_public_key(raw)
    except Exception as e:
        die("签名公钥格式无效: %s" % e)
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        die("签名公钥必须是 ECDSA P-256 (prime256v1) 公钥")
    return key


def is_token(s):
    return bool(s) and len(s) <= MAX_NAME and s not in (".", "..") and bool(TOKEN_RE.match(s))


def is_abs_path(p):
    if not p or len(p) < 2 or len(p) > MAX_PATH:
        return False
    if not p.startswith("/") or p.endswith("/") or ".." in p or "//" in p:
        return False
    return bool(PATH_RE.match(p))


def read_key(path):
    try:
        raw = open(path, "rb").read()
    except OSError as e:
        die("读取密钥文件失败: %s" % e)
    if len(raw) == 32:
        return raw
    txt = raw.decode("ascii", "ignore")
    txt = "".join(txt.split())
    if len(txt) != 64 or not re.match(r"^[0-9a-fA-F]{64}$", txt):
        die("密钥文件无效：应为 64 位十六进制（或 32 字节原始密钥）")
    return bytes.fromhex(txt)


def cmd_keygen(args):
    out = args.output or "secret.key"
    key = os.urandom(32)
    hexs = key.hex()
    with open(out, "w", encoding="ascii") as f:
        f.write(hexs + "\n")
    try:
        os.chmod(out, 0o600)
    except OSError:
        pass
    print("已生成加密密钥: %s" % os.path.abspath(out))
    print("KEY " + hexs)
    print("请把该文件同时保存到 PC（打包用）和车机 /var/ota/secret.key（解密用，权限 600），切勿外泄。")


def cmd_sign_keygen(args):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except Exception:
        die("缺少 cryptography 库，请先执行: pip install cryptography")
    priv_path = args.output or DEFAULT_SIGN_KEY
    pub_path = args.public or DEFAULT_PUB_KEY
    if not args.force and (os.path.exists(priv_path) or os.path.exists(pub_path)):
        die("签名密钥已存在；更换签名密钥需要把新公钥重新编译进车机 bota_crypt，不能直接覆盖。确需更换请加 --force")
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(priv_path, "wb") as f:
        f.write(priv_pem)
    with open(pub_path, "wb") as f:
        f.write(pub_pem)
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass
    print("已生成签名私钥: %s（只留在你的电脑/离线备份，绝不能发给客户）" % os.path.abspath(priv_path))
    print("已生成签名公钥: %s" % os.path.abspath(pub_path))
    print("注意：要让现有车机接受新私钥签的包，必须把新公钥编译进 bota_crypt 并给所有车升级；仅换电脑上的密钥文件无效。")


def collect_from_dir(path):
    files = {}
    for root, dirs, names in os.walk(path):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for n in names:
            if n.startswith(".") or n in ("Thumbs.db", "desktop.ini"):
                continue
            full = os.path.join(root, n)
            if not os.path.isfile(full):
                continue
            if n in files:
                die("目录中存在重名文件: %s（组件包要求所有文件平铺且文件名唯一）" % n)
            files[n] = open(full, "rb").read()
    return files


def collect_from_zip(path):
    files = {}
    try:
        zf = zipfile.ZipFile(path)
    except Exception as e:
        die("无法读取 zip: %s" % e)
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        names = []
        for i in infos:
            nm = i.filename.replace("\\", "/")
            if "__MACOSX/" in nm or nm.endswith("/.DS_Store"):
                continue
            names.append(nm)
        prefix = ""
        roots = [n.split("/")[0] + "/" if "/" in n else "" for n in names]
        if roots and roots[0] and all(r == roots[0] for r in roots):
            prefix = roots[0]
        for nm in names:
            rel = nm[len(prefix):] if prefix and nm.startswith(prefix) else nm
            base = rel.split("/")[-1]
            if not base or base.startswith(".") or base in ("Thumbs.db", "desktop.ini"):
                continue
            if base in files:
                die("zip 中存在重名文件: %s" % base)
            files[base] = zf.read(nm)
    return files


def parse_and_validate_manifest(files):
    if "manifest.txt" not in files:
        die("包内缺少 manifest.txt（需放在最外层）")
    try:
        text = files["manifest.txt"].decode("utf-8-sig")
    except Exception as e:
        die("manifest.txt 不是 UTF-8 文本: %s" % e)

    meta = {"name": "", "version": "", "seq": ""}
    file_srcs = []
    post_srcs = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0].startswith("name="):
            v = parts[0][5:]
            if not is_token(v):
                die("manifest 中 name 非法: %r" % v)
            meta["name"] = v
        elif parts[0].startswith("version="):
            v = parts[0][8:]
            if not is_token(v):
                die("manifest 中 version 非法: %r" % v)
            meta["version"] = v
        elif parts[0].startswith("seq="):
            v = parts[0][4:]
            if not re.match(r"^\d{1,10}$", v):
                die("manifest 中 seq 非法: %r" % v)
            meta["seq"] = v
        elif parts[0] == "file":
            if len(parts) < 3:
                die("manifest 中 file 行格式错误: %s" % line)
            src, dst = parts[1], parts[2]
            mode = parts[3] if len(parts) >= 4 else "755"
            if not is_token(src):
                die("manifest 中源文件名非法: %s" % src)
            if src not in files:
                die("包内缺少 manifest 引用的文件: %s" % src)
            if not is_abs_path(dst):
                die("manifest 中目标路径非法: %s" % dst)
            if not MODE_RE.match(mode):
                die("manifest 中权限非法: %s" % mode)
            file_srcs.append(src)
        elif parts[0] == "post":
            if len(parts) < 2 or not is_token(parts[1]):
                die("manifest 中 post 行格式错误: %s" % line)
            if parts[1] not in files:
                die("包内缺少 manifest 引用的 post 文件: %s" % parts[1])
            post_srcs.append(parts[1])
        elif parts[0] == "del":
            if len(parts) < 2 or not is_abs_path(parts[1]):
                die("manifest 中 del 路径非法: %s" % line)
        else:
            die("manifest 存在未知清单项: %s" % line)

    if not meta["name"] or not meta["version"] or not meta["seq"]:
        die("manifest 缺少 name= / version= / seq=（加密包要求三者齐全）")
    if not file_srcs:
        die("manifest 没有任何 file 条目")

    ordered = ["manifest.txt"]
    for s in file_srcs + post_srcs:
        if s not in ordered:
            ordered.append(s)
    total = sum(len(files[n]) for n in ordered)
    return meta, ordered, total


def normalize_vins(text):
    """解析 VIN 绑定列表：支持逗号/中文逗号/空格分隔；空或 None 返回 []"""
    if not text:
        return []
    parts = [x.strip().upper() for x in re.split(r"[,，;；\s]+", str(text)) if x.strip()]
    out = []
    for v in parts:
        if not VIN_RE.match(v):
            die("VIN 格式非法: %s（应为 17 位，不含字母 I/O/Q）" % v)
        if v not in out:
            out.append(v)
    if len(out) > 16:
        die("最多绑定 16 个 VIN")
    return out


def signed_meta_bytes(meta, vins):
    txt = "name=%s\nversion=%s\nseq=%s\n" % (meta.get("name", ""), meta.get("version", ""), meta.get("seq", ""))
    if vins:
        txt += "vin=%s\n" % ",".join(vins)
    return txt.encode("ascii")


def signature_message(meta, vins, payload):
    return SIGN_CONTEXT + signed_meta_bytes(meta, vins) + b"\n" + payload


def sign_payload(private_key, meta, vins, payload):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    return private_key.sign(signature_message(meta, vins, payload), ec.ECDSA(hashes.SHA256()))


def verify_payload(public_key, meta, vins, payload, sig):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        public_key.verify(sig, signature_message(meta, vins, payload), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def build_payload(files, ordered, vins=None, legacy=False):
    vins = vins or []
    out = bytearray()
    if legacy:
        # 旧版 1.1.0 车机只认 BOTAPKG1（用于通过手机 OTA 自更新到 1.2.0）
        out += b"BOTAPKG1"
        out += struct.pack("<I", len(ordered))
        for name in ordered:
            nb = name.encode("ascii")
            data = files[name]
            out += struct.pack("<H", len(nb)) + nb + struct.pack("<I", len(data)) + data
        return bytes(out)
    out += b"BOTAPKG2"
    out += struct.pack("<H", len(vins))
    for v in vins:
        vb = v.encode("ascii")
        out += struct.pack("<H", len(vb)) + vb
    out += struct.pack("<I", len(ordered))
    for name in ordered:
        nb = name.encode("ascii")
        data = files[name]
        out += struct.pack("<H", len(nb)) + nb + struct.pack("<I", len(data)) + data
    return bytes(out)


def encrypt_package(payload, meta, key, aesgcm, vins=None, sign_key=None):
    vins = vins or []
    if sign_key is None:
        die("内部错误：加密包必须签名，缺少签名私钥")
    sig = sign_payload(sign_key, meta, vins, payload)
    meta_base = signed_meta_bytes(meta, vins)
    meta_bytes = meta_base + ("sigalg=%s\nsig=%s\n" % (SIGN_ALG, sig.hex())).encode("ascii")
    if len(meta_bytes) > 65535:
        die("包元数据过长")
    nonce = os.urandom(12)
    header = MAGIC + bytes([1, 0]) + struct.pack("<H", len(meta_bytes)) + meta_bytes \
        + nonce + struct.pack("<I", len(payload))
    ct = aesgcm.encrypt(nonce, payload, header)
    return header + ct, sig


def split_meta_fields(meta_text):
    fields = {}
    for raw in meta_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if "=" not in line:
            die("加密包头字段格式损坏: %r" % line)
        k, v = line.split("=", 1)
        if k in fields:
            die("加密包头字段重复: %s" % k)
        fields[k] = v
    return fields


def parse_outer(blob):
    if len(blob) < 44 or blob[:8] != MAGIC:
        die("不是有效的 .bota 加密包")
    ver, flags = blob[8], blob[9]
    if ver != 1:
        die("不支持的加密包版本: %d" % ver)
    meta_len = struct.unpack_from("<H", blob, 10)[0]
    hdr_len = 28 + meta_len
    if len(blob) < hdr_len + 16:
        die("加密包头损坏")
    meta_text = blob[12:12 + meta_len].decode("utf-8", "replace")
    fields = split_meta_fields(meta_text)
    nonce = blob[12 + meta_len:24 + meta_len]
    plain_len = struct.unpack_from("<I", blob, 24 + meta_len)[0]
    if len(blob) != hdr_len + plain_len + 16:
        die("加密包长度不匹配（文件被截断或损坏）")
    return {
        "meta_text": meta_text,
        "fields": fields,
        "aad": blob[:hdr_len],
        "nonce": nonce,
        "ct": blob[hdr_len:],
        "plain_len": plain_len,
    }


def parse_payload(plain):
    if len(plain) < 12 or plain[:8] not in (INNER_MAGIC, b"BOTAPKG1", b"BOTAPKG2"):
        die("解密后数据格式错误")
    pos = 8
    vins = []
    if plain[:8] == b"BOTAPKG2":
        if pos + 2 > len(plain):
            die("包数据损坏")
        nvin = struct.unpack_from("<H", plain, pos)[0]
        pos += 2
        if nvin > 16:
            die("包内 VIN 列表异常")
        for _ in range(nvin):
            if pos + 2 > len(plain):
                die("包数据损坏")
            vl = struct.unpack_from("<H", plain, pos)[0]
            pos += 2
            if vl != 17 or pos + 17 > len(plain):
                die("包内 VIN 格式错误")
            v = plain[pos:pos + 17].decode("ascii", "replace").upper()
            pos += 17
            if not VIN_RE.match(v):
                die("包内 VIN 格式错误: %s" % v)
            vins.append(v)
    if pos + 4 > len(plain):
        die("包数据损坏")
    count = struct.unpack_from("<I", plain, pos)[0]
    pos += 4
    if count < 1 or count > MAX_FILES:
        die("包内文件数量异常")
    files = {}
    order = []
    for _ in range(count):
        if pos + 2 > len(plain):
            die("包数据损坏")
        nlen = struct.unpack_from("<H", plain, pos)[0]
        pos += 2
        if nlen == 0 or nlen > MAX_NAME or pos + nlen + 4 > len(plain):
            die("包数据损坏")
        name = plain[pos:pos + nlen].decode("ascii", "replace")
        pos += nlen
        if not is_token(name) or name in files:
            die("包内文件名非法或重名: %s" % name)
        dlen = struct.unpack_from("<I", plain, pos)[0]
        pos += 4
        if pos + dlen > len(plain):
            die("包数据损坏")
        files[name] = plain[pos:pos + dlen]
        order.append(name)
        pos += dlen
    if pos != len(plain):
        die("包数据有多余内容")
    return files, order, vins


def manifest_meta(files):
    if "manifest.txt" not in files:
        die("加密包内缺少 manifest.txt")
    meta = {"name": "", "version": "", "seq": ""}
    try:
        text = files["manifest.txt"].decode("utf-8-sig")
    except Exception as e:
        die("包内 manifest.txt 不是 UTF-8 文本: %s" % e)
    for raw in text.splitlines():
        s = raw.strip()
        for k in ("name", "version", "seq"):
            if s.startswith(k + "="):
                meta[k] = s.split("=", 1)[1]
    if not meta["name"] or not meta["version"] or not meta["seq"]:
        die("包内 manifest 缺少 name/version/seq")
    return meta


def verify_outer_meta_and_signature(o, plain, public_key):
    fields = o["fields"]
    if fields.get("sigalg") != SIGN_ALG or not fields.get("sig"):
        die("缺少数字签名（此升级包未签名，1.4.5 及以上车机拒绝安装）")
    try:
        sig = bytes.fromhex(fields["sig"])
    except Exception:
        die("数字签名格式无效")
    outer_meta = {
        "name": fields.get("name", ""),
        "version": fields.get("version", ""),
        "seq": fields.get("seq", ""),
    }
    if not outer_meta["name"] or not outer_meta["version"] or not outer_meta["seq"]:
        die("加密包头缺少 name/version/seq")
    outer_vins = normalize_vins(fields.get("vin", ""))
    if not verify_payload(public_key, outer_meta, outer_vins, plain, sig):
        die("签名校验失败：VIN、组件内容或包信息被修改，或签名密钥不匹配")
    return outer_meta, outer_vins, sig


def load_input(path):
    if not os.path.exists(path):
        die("输入不存在: %s" % path)
    if os.path.isdir(path):
        return collect_from_dir(path)
    if path.lower().endswith(".zip"):
        return collect_from_zip(path)
    die("输入必须是组件包目录或 .zip 文件")


def cmd_check(args):
    files = load_input(args.input)
    meta, ordered, total = parse_and_validate_manifest(files)
    print("OK name=%s version=%s seq=%s files=%d bytes=%d" % (
        meta["name"], meta["version"], meta["seq"], len(ordered), total))


def cmd_pack(args):
    key = read_key(args.key)
    sign_path = args.sign_key or DEFAULT_SIGN_KEY
    sign_key = load_sign_private(sign_path)
    files = load_input(args.input)
    meta, ordered, total = parse_and_validate_manifest(files)
    vins = normalize_vins(getattr(args, "vin", None))
    legacy = bool(getattr(args, "legacy", False))
    if legacy and vins:
        die("--legacy 不能和 --vin 同时使用（旧版 1.1.0 车机不认 VIN 绑定）")
    payload = build_payload(files, ordered, vins, legacy=legacy)
    if len(payload) > 30 * 1024 * 1024:
        die("包体超过 30MB 限制")
    AESGCM = load_aead()
    blob, sig = encrypt_package(payload, meta, key, AESGCM(key), vins, sign_key=sign_key)
    out = args.output or "%s-%s-Seq%s.bota" % (meta["name"], meta["version"], meta["seq"])
    with open(out, "wb") as f:
        f.write(blob)
    print("已生成已签名加密包: %s" % out)
    print("  组件: %s  版本: %s  Seq: %s" % (meta["name"], meta["version"], meta["seq"]))
    if legacy:
        print("  内层格式: BOTAPKG1（兼容旧版 1.1.0 车机，用于 OTA 自更新）")
    if vins:
        print("  绑定 VIN: %s" % ", ".join(vins))
    else:
        print("  绑定 VIN: 无（通用包，任何拥有同一 key 的车都能装）")
    print("  文件: %d 个  明文 %d 字节 → 密文包 %d 字节（AES-256-GCM）" % (len(ordered), total, len(blob)))
    print("  数字签名: ECDSA P-256 / SHA-256（%d 字节，私钥 %s）" % (len(sig), os.path.basename(sign_path)))


def cmd_info(args):
    blob = open(args.input, "rb").read()
    o = parse_outer(blob)
    m = o["fields"]
    print("文件: %s (%d 字节)" % (args.input, len(blob)))
    print("组件: %s  版本: %s  Seq: %s" % (m.get("name"), m.get("version"), m.get("seq")))
    print("绑定 VIN: %s" % (m.get("vin", "无（通用包，任何车都能装）").replace(",", ", ")))
    sig_hex = m.get("sig", "")
    if m.get("sigalg") == SIGN_ALG and sig_hex and len(sig_hex) % 2 == 0:
        print("数字签名: 已签名 ECDSA P-256 / SHA-256（%d 字节；完整验签请用 unpack 或车机端）" % (len(sig_hex) // 2))
    else:
        print("数字签名: 未签名或格式不完整（1.4.5+ 车机会拒绝）")
    print("加密算法: AES-256-GCM / 明文 %d 字节，密文 %d 字节（含 16 字节 tag）" % (o["plain_len"], len(o["ct"])))


def cmd_unpack(args):
    AESGCM = load_aead()
    key = read_key(args.key)
    pub_path = args.pub_key or DEFAULT_PUB_KEY
    public_key = load_sign_public(pub_path)
    blob = open(args.input, "rb").read()
    o = parse_outer(blob)
    try:
        plain = AESGCM(key).decrypt(o["nonce"], o["ct"], o["aad"])
    except Exception:
        die("解密校验失败（密钥不匹配，或升级包被篡改/损坏）")
    outer_meta, outer_vins, sig = verify_outer_meta_and_signature(o, plain, public_key)
    files, order, vins = parse_payload(plain)
    meta = manifest_meta(files)
    if outer_meta != meta:
        die("签名校验失败：加密包头与包内 manifest 的名称/版本/Seq 不一致")
    if outer_vins != vins:
        die("签名校验失败：加密包头 VIN 预览与密文内 VIN 列表不一致")
    outdir = args.output or ("%s-%s" % (meta.get("name", "pkg"), meta.get("version", "out")))
    os.makedirs(outdir, exist_ok=True)
    for n in order:
        with open(os.path.join(outdir, n), "wb") as f:
            f.write(files[n])
    print("已验签并解密到: %s" % outdir)
    print("  组件: %s  版本: %s  Seq: %s  文件 %d 个" % (meta.get("name"), meta.get("version"), meta.get("seq"), len(order)))
    print("  绑定 VIN: %s" % (", ".join(vins) if vins else "无（通用包）"))
    print("  数字签名: 有效（ECDSA P-256 / SHA-256，%d 字节）" % len(sig))


def main():
    ap = argparse.ArgumentParser(description="Bimmer Lab OTA 加密签名包工具")
    sub = ap.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="生成 32 字节 AES 加密密钥 secret.key")
    k.add_argument("-o", "--output", default="secret.key")
    k.set_defaults(func=cmd_keygen)

    sk = sub.add_parser("sign-keygen", help="生成 ECDSA P-256 签名密钥（更换需重新编译车机 bota_crypt）")
    sk.add_argument("-o", "--output", default=None)
    sk.add_argument("--public", default=None)
    sk.add_argument("--force", action="store_true")
    sk.set_defaults(func=cmd_sign_keygen)

    c = sub.add_parser("check", help="只校验组件包清单并输出名称/版本/Seq（不加密）")
    c.add_argument("input")
    c.set_defaults(func=cmd_check)

    p = sub.add_parser("pack", help="把组件包目录/zip 打成带数字签名的 .bota 加密包")
    p.add_argument("input")
    p.add_argument("-k", "--key", required=True)
    p.add_argument("-s", "--sign-key", default=None, help="签名私钥（默认使用工具目录下 sign_private.pem）")
    p.add_argument("-o", "--output")
    p.add_argument("--vin", help="绑定 VIN（17 位；多个用逗号隔开；不填=通用包）")
    p.add_argument("--legacy", action="store_true", help="使用旧版 BOTAPKG1 内层格式（仅用于 1.1.0 车机 OTA 自更新到 1.2.0）")
    p.set_defaults(func=cmd_pack)

    i = sub.add_parser("info", help="查看 .bota 外层信息")
    i.add_argument("input")
    i.set_defaults(func=cmd_info)

    u = sub.add_parser("unpack", help="用密钥解密并校验数字签名到目录")
    u.add_argument("input")
    u.add_argument("-k", "--key", required=True)
    u.add_argument("-p", "--pub-key", default=None, help="验签公钥（默认使用工具目录下 sign_public.pem）")
    u.add_argument("-o", "--output")
    u.set_defaults(func=cmd_unpack)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()