# -*- coding: utf-8 -*-
"""用标准 tar.gz 复现 fnpack 的 FPK 打包。

结构：fpk = tar.gz { manifest, app.tgz, cmd/, config/, wizard/, ICON.PNG, ICON_256.PNG }
      app.tgz = tar.gz { app/ 载荷（tar 内无 app/ 前缀）}

权限按官方 fnpack 规范归一：目录 0755、cmd/ 与 wizard/ 下脚本 0755、其余文件 0644，
属主统一 root:root，避免 Windows 下 0666 带来的权限问题。
"""
import io
import os
import tarfile

ROOT = r"C:\Users\Administrator\Doubao\chats\2026-10-13\new-chat-4\netmon-merged"
OUT = r"C:\Users\Administrator\Doubao\chats\2026-10-13\new-chat-4\网络监控-1.3.50-内置下行带宽消耗器.fpk"

DIR_MODE = 0o755
EXEC_MODE = 0o755
FILE_MODE = 0o644


def norm(info, mode):
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    return info


def add_tree(tf, src_dir, arc_prefix=""):
    for name in sorted(os.listdir(src_dir)):
        p = os.path.join(src_dir, name)
        arc = (arc_prefix + "/" + name) if arc_prefix else name
        ti = tf.gettarinfo(p, arcname=arc)
        if ti.isdir():
            tf.addfile(norm(ti, DIR_MODE))
            add_tree(tf, p, arc)
        else:
            is_exec = arc.startswith("cmd/") or arc.startswith("wizard/")
            norm(ti, EXEC_MODE if is_exec else FILE_MODE)
            with open(p, "rb") as f:
                tf.addfile(ti, f)


# 1) app.tgz：app/ 载荷
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as at:
    add_tree(at, os.path.join(ROOT, "app"))
app_tgz = buf.getvalue()

# 2) fpk：顶层
with tarfile.open(OUT, "w:gz") as fpk:
    info = norm(tarfile.TarInfo("app.tgz"), FILE_MODE)
    info.size = len(app_tgz)
    fpk.addfile(info, io.BytesIO(app_tgz))
    for name in ("manifest", "cmd", "config", "wizard", "ICON.PNG", "ICON_256.PNG"):
        p = os.path.join(ROOT, name)
        if os.path.isdir(p):
            add_tree(fpk, p, name)
        elif os.path.isfile(p):
            ti = fpk.gettarinfo(p, arcname=name)
            fpk.addfile(norm(ti, FILE_MODE), open(p, "rb"))

print("OK %s (%d bytes)" % (OUT, os.path.getsize(OUT)))