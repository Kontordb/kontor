#!/usr/bin/env python3
"""Draws Kontor's logos, concepts and mascot sketches as SVG.

Run from the repository root: python3 brand/make.py
It writes brand/logo, brand/concepts and brand/mascot, and copies the
favicon and lockups the docs book uses into docs/theme and docs/src/images.
The drawings are plain strokes, so they need no font.
"""
import math, os, shutil, sys
OUT = "brand"
INK, PAPER, SEAL, HARBOUR, MIST = "#16191E", "#FBFAF7", "#C0392B", "#1E6370", "#E4ECEB"
NIGHT, SEAL_N = "#0F1215", "#E0564A"

def svg(w, h, body, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="{title}">'
            f'<title>{title}</title>{body}</svg>\n')

# The mark: a merchant's mark in the shape of a K. A staff, a yard across
# its top as on a cog's mast, two arms, and a ring at its foot.
import itertools
_ids = itertools.count()
def mark(color, sw=5.5, x=0, y=0, s=1.0):
    n = next(_ids)
    return (f'<g transform="translate({x} {y}) scale({s})" fill="none" stroke="{color}" stroke-width="{sw}" '
            f'stroke-linecap="square" stroke-linejoin="miter">'
            '<path d="M24 12V45"/>'            # staff
            '<path d="M17.5 12H30.5"/>'        # yard
            f'<clipPath id="k{n}"><rect x="24" width="40" height="64"/></clipPath>'
            f'<path clip-path="url(#k{n})" d="M24 35L45 14M31.5 28L46 48"/>'  # arms, cut at the staff
            '<circle cx="24" cy="51" r="6"/>'  # ring
            '</g>')

# The wordmark, drawn from strokes so it needs no font.
def wordmark(color, sw=6, x=0, y=0):
    h = 40; g = 10; c = sw / 2
    parts = []; cx = 0
    def K(o):
        return f'<path d="M{o+c} 0V{h}"/><path d="M{o+c} 25L{o+26} 0"/><path d="M{o+10} 17L{o+27} {h}"/>', 27
    def O(o):
        return f'<circle cx="{o+20}" cy="20" r="{20-c}"/>', 40
    def N(o):
        return f'<path d="M{o+c} {h}V0L{o+28-c} {h}V0"/>', 28
    def T(o):
        return f'<path d="M{o} {c}H{o+28}"/><path d="M{o+14} 0V{h}"/>', 28
    def R(o):
        return (f'<path d="M{o+c} {h}V{c}H{o+15}A{11-c/2+1} {11-c/2+1} 0 0 1 {o+15} {23-c}H{o+c}"/>'
                f'<path d="M{o+13} {23-c}L{o+27} {h}"/>'), 27
    for f in (K, O, N, T, O, R):
        p, w = f(cx); parts.append(p); cx += w + g
    width = cx - g
    return (f'<g transform="translate({x} {y})" fill="none" stroke="{color}" stroke-width="{sw}" '
            f'stroke-linecap="butt" stroke-linejoin="miter">' + "".join(parts) + '</g>'), width

def seal(fill, ink, x=0, y=0, s=1.0):
    # A wax seal: a disc with a soft, uneven rim, and the mark pressed in.
    pts = []
    n = 96
    for i in range(n):
        a = 2 * math.pi * i / n
        r = 29 + 1.1 * math.sin(5 * a + .4) + .7 * math.sin(9 * a + 2) + .4 * math.sin(14 * a)
        pts.append(f"{32 + r*math.cos(a):.2f} {32 + r*math.sin(a):.2f}")
    rim = "M" + "L".join(pts) + "Z"
    return (f'<g transform="translate({x} {y}) scale({s})">'
            f'<path d="{rim}" fill="{fill}" stroke="{fill}" stroke-width="2.5" stroke-linejoin="round"/>'
            f'<circle cx="32" cy="32" r="23.5" fill="none" stroke="{ink}" stroke-opacity=".35" stroke-width="1.2"/>'
            + mark(ink, 4.6, 32 - 31 * .62 + 1.2, 32 - 31.5 * .62 - 1.2, .62) +
            '</g>')

def write(name, data):
    p = os.path.join(OUT, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(data)

write("logo/mark.svg", svg(64, 64, mark(INK), "Kontor"))
write("logo/mark-dark.svg", svg(64, 64, mark(PAPER), "Kontor"))
write("logo/mark-seal.svg", svg(64, 64, mark(SEAL), "Kontor"))
write("logo/seal.svg", svg(64, 64, seal(SEAL, PAPER), "Kontor"))
wm, ww = wordmark(INK)
write("logo/wordmark.svg", svg(ww, 40, wm, "Kontor"))
wmd, _ = wordmark(PAPER)
write("logo/wordmark-dark.svg", svg(ww, 40, wmd, "Kontor"))
def lockup(markc, wordc, bg=None):
    W = 64 + 24 + ww * .9 + 8; H = 64
    b = f'<rect width="{W}" height="{H}" fill="{bg}"/>' if bg else ""
    w, _ = wordmark(wordc, 6)
    return svg(round(W), H, b + mark(markc) + f'<g transform="translate(88 14.5) scale(.9)">{w}</g>', "Kontor")
write("logo/lockup.svg", lockup(SEAL, INK))
write("logo/lockup-dark.svg", lockup(SEAL_N, PAPER))
# App icon: the seal on a square tile.
icon = svg(512, 512, f'<rect width="512" height="512" rx="112" fill="{PAPER}"/>' + seal(SEAL, PAPER, 32, 32, 7), "Kontor")
write("logo/app-icon.svg", icon)
icon_d = svg(512, 512, f'<rect width="512" height="512" rx="112" fill="{NIGHT}"/>' + seal(SEAL_N, NIGHT, 32, 32, 7), "Kontor")
write("logo/app-icon-dark.svg", icon_d)
# Favicon: the mark alone reads better than the seal at 16 pixels.
fav = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><style>g{stroke:#C0392B}'
       '@media (prefers-color-scheme:dark){g{stroke:#E0564A}}</style>'
       + mark(SEAL, 6.5).replace(f' stroke="{SEAL}"', "") + '</svg>\n')
write("logo/favicon.svg", fav)

# Concept B, "Ledger": a K made of log entries. The staff is a stack of
# pages; the arms are two entries chained to it; one is cosigned (the dot).
ledger = (
    f'<g fill="{INK}">'
    '<rect x="10" y="8" width="12" height="14" rx="2"/>'
    '<rect x="10" y="25" width="12" height="14" rx="2"/>'
    '<rect x="10" y="42" width="12" height="14" rx="2"/>'
    '<rect x="27" y="14" width="22" height="10" rx="2" transform="rotate(-38 27 24)"/>'
    '<rect x="28" y="38" width="22" height="10" rx="2" transform="rotate(38 28 38)"/>'
    '</g>'
    f'<circle cx="52" cy="10" r="4.5" fill="{SEAL}"/>')
write("concepts/b-ledger.svg", svg(64, 64, ledger, "Kontor concept B: ledger"))

# Concept C, "Keyhole": the wordmark alone, its first O a keyhole.
def kw(color, hole):
    sw, c, h = 6, 3, 40
    p = [f'<path d="M{c} 0V{h}M{c} 25L26 0M10 17L27 {h}"/>']
    o = 37
    p.append(f'<circle cx="{o+20}" cy="20" r="17"/>')
    p.append(f'<path fill="{hole}" stroke="none" d="M{o+20} 10a5.5 5.5 0 0 1 3.2 10l2.3 10h-11l2.3-10a5.5 5.5 0 0 1 3.2-10z"/>')
    o += 50
    p.append(f'<path d="M{o+c} {h}V0L{o+25} {h}V0"/>'); o += 38
    p.append(f'<path d="M{o} {c}H{o+28}M{o+14} 0V{h}"/>'); o += 38
    p.append(f'<circle cx="{o+20}" cy="20" r="17"/>'); o += 50
    p.append(f'<path d="M{o+c} {h}V{c}H{o+15}A9 9 0 0 1 {o+15} 20H{o+c}M{o+13} 20L{o+27} {h}"/>')
    return f'<g fill="none" stroke="{color}" stroke-width="{sw}">' + "".join(p) + "</g>", o + 27
w, W = kw(INK, SEAL)
write("concepts/c-keyhole.svg", svg(W, 40, w, "Kontor concept C: keyhole").replace(f'viewBox="0 0 {W} 40"', f'viewBox="-4 -4 {W+8} 48"'))

# Mascot 1: a hermit crab. It lives in a shell it does not own and carries
# its own armour, as Kontor lives on hardware it does not trust.
def crab():
    sand, dark = "#E07A4F", "#9C3F23"
    g = []
    # legs
    for i, (x, y) in enumerate([(70, 150), (84, 156), (98, 160)]):
        g.append(f'<path d="M{x} {y-14}q-10 12-22 18" stroke="{dark}" stroke-width="6" fill="none" stroke-linecap="round"/>')
    # shell: a whorl around the seal
    g.append(f'<path d="M96 156C84 100 128 62 176 70C222 78 232 140 196 158C170 168 120 166 96 156Z" fill="{HARBOUR}" stroke="{INK}" stroke-width="4" stroke-linejoin="round"/>')
    sp = []
    for i in range(0, 121):
        t = i / 120 * 1.6 * 2 * math.pi
        r = 20 + 30 * t / (1.6 * 2 * math.pi)
        sp.append(f"{160 + r*math.cos(t + 2.2):.1f} {118 + .8*r*math.sin(t + 2.2):.1f}")
    g.append(f'<path d="M{"L".join(sp)}" fill="none" stroke="{INK}" stroke-width="3.5" stroke-linecap="round" opacity=".55"/>')
    g.append(f'<path d="M140 84c12-8 30-8 40 2" fill="none" stroke="{PAPER}" stroke-opacity=".45" stroke-width="4" stroke-linecap="round"/>')
    g.append(f'<circle cx="160" cy="118" r="15" fill="{SEAL}"/>')
    g.append(f'<g transform="translate(149.5 104.5) scale(.42)" fill="none" stroke="{PAPER}" stroke-width="6" stroke-linecap="square"><path d="M24 12V45M17.5 12H30.5M27 32L45 14M31.5 28L46 48"/><circle cx="24" cy="51" r="6"/></g>')
    # body
    g.append(f'<path d="M100 140c-25 2-45-6-50-22c-4-14 10-24 28-22c14 2 22 12 22 22z" fill="{sand}" stroke="{INK}" stroke-width="4" stroke-linejoin="round"/>')
    # big claw and small claw
    g.append(f'<path d="M58 124c-16 2-30-6-30-18c0-10 12-16 22-12l-8 10 14 0c6 6 6 14 2 20z" fill="{sand}" stroke="{INK}" stroke-width="4" stroke-linejoin="round"/>')
    g.append(f'<ellipse cx="72" cy="140" rx="10" ry="7" fill="{sand}" stroke="{INK}" stroke-width="4"/>')
    # eyes on stalks
    for x, dx in [(78, -10), (90, 2)]:
        g.append(f'<path d="M{x} 100l{dx} -26" stroke="{INK}" stroke-width="4" stroke-linecap="round"/>')
        g.append(f'<circle cx="{x+dx}" cy="70" r="9" fill="{PAPER}" stroke="{INK}" stroke-width="4"/><circle cx="{x+dx+2}" cy="71" r="4" fill="{INK}"/>')
    g.append(f'<ellipse cx="128" cy="172" rx="80" ry="6" fill="{INK}" opacity=".12"/>')
    return "".join(g)
write("mascot/hermit-crab.svg", svg(240, 190, crab(), "Kontor mascot sketch: a hermit crab"))

# Mascot 2: a harbour seal balancing a wax seal on its nose.
def harbour_seal():
    body, belly = "#7D8C93", "#B9C4C7"
    g = []
    g.append(f'<ellipse cx="120" cy="178" rx="90" ry="6" fill="{INK}" opacity=".12"/>')
    # tail flippers
    g.append(f'<path d="M190 168c14-4 26 2 30 10c-12 0-22-2-30-4z M190 168c10-12 24-14 32-10c-8 8-18 12-30 14z" fill="{body}" stroke="{INK}" stroke-width="4" stroke-linejoin="round"/>')
    # body
    g.append(f'<path d="M70 120c-6-30 10-52 34-52c26 0 34 22 40 46c8 30 30 44 52 52c-40 10-100 12-120 2c-8-12-10-28-6-48z" fill="{body}" stroke="{INK}" stroke-width="4" stroke-linejoin="round"/>')
    g.append(f'<path d="M80 126c6 22 20 38 40 44" fill="none" stroke="{belly}" stroke-width="10" stroke-linecap="round"/>')
    # front flipper
    g.append(f'<path d="M100 140c-6 16-16 24-28 26c4-12 10-22 22-30z" fill="{body}" stroke="{INK}" stroke-width="4" stroke-linejoin="round"/>')
    # face
    g.append(f'<circle cx="94" cy="88" r="4.5" fill="{INK}"/><circle cx="114" cy="86" r="4.5" fill="{INK}"/>')
    g.append(f'<ellipse cx="104" cy="70" rx="5" ry="3.5" fill="{INK}"/>')
    g.append(f'<path d="M98 98q6 5 12 0" fill="none" stroke="{INK}" stroke-width="3" stroke-linecap="round"/>')
    for d in ("M90 98l-16-2", "M90 101l-15 4", "M118 96l16-3", "M118 99l15 3"):
        g.append(f'<path d="{d}" stroke="{INK}" stroke-width="2" stroke-linecap="round"/>')
    # the wax seal, balanced on the nose
    pts = []
    for i in range(60):
        a = 2*math.pi*i/60; r = 19 + .9*math.sin(5*a+.4) + .6*math.sin(9*a+2)
        pts.append(f"{104+r*math.cos(a):.1f} {40+r*math.sin(a):.1f}")
    g.append(f'<path d="M{"L".join(pts)}Z" fill="{SEAL}" stroke="{INK}" stroke-width="3"/>')
    g.append(f'<g transform="translate(93.5 26.5) scale(.42)" fill="none" stroke="{PAPER}" stroke-width="6" stroke-linecap="square"><path d="M24 12V45M17.5 12H30.5M27 32L45 14M31.5 28L46 48"/><circle cx="24" cy="51" r="6"/></g>')
    return "".join(g)
write("mascot/harbour-seal.svg", svg(240, 190, harbour_seal(), "Kontor mascot sketch: a harbour seal"))

for src, dst in [("logo/favicon.svg", "docs/theme/favicon.svg"),
                 ("logo/lockup.svg", "docs/src/images/lockup.svg"),
                 ("logo/lockup-dark.svg", "docs/src/images/lockup-dark.svg")]:
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(os.path.join(OUT, src), dst)

# PNG copies for places that take no SVG, if rsvg-convert is installed.
if shutil.which("rsvg-convert"):
    import subprocess
    for src, dst, px in [("logo/app-icon.svg", "logo/app-icon-512.png", 512),
                         ("logo/app-icon.svg", "logo/app-icon-192.png", 192),
                         ("logo/app-icon.svg", "logo/apple-touch-icon.png", 180),
                         ("logo/lockup.svg", "logo/lockup.png", 1200)]:
        subprocess.run(["rsvg-convert", "-w", str(px), os.path.join(OUT, src),
                        "-o", os.path.join(OUT, dst)], check=True)
    subprocess.run(["rsvg-convert", "-w", "32", os.path.join(OUT, "logo/favicon.svg"),
                    "-o", "docs/theme/favicon.png"], check=True)
