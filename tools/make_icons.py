"""make_icons.py — 產生兩 App 的區別性圖示。
vuln_agent: 紅底 + 白色「開鎖」(脆弱);secure_agent: 綠底 + 白色盾牌(安全)。
輸出 icon.png(全幅)與 foreground.png(透明底,供 adaptive icon)。
"""
import math
import os

from PIL import Image, ImageDraw

W = 1024
RED = (198, 40, 40, 255)      # #C62828
GREEN = (46, 125, 50, 255)    # #2E7D32
WHITE = (255, 255, 255, 255)
HERE = os.path.dirname(os.path.abspath(__file__))


def rounded_rect(draw, box, r, fill):
    draw.rounded_rectangle(box, radius=r, fill=fill)


def draw_padlock(size, color, opened):
    """回傳一張 RGBA 圖,中央畫白色掛鎖(opened=True 為開鎖)。"""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    cx = size // 2
    body_w, body_h = int(size * 0.42), int(size * 0.34)
    body_top = int(size * 0.50)
    rounded_rect(d, [cx - body_w // 2, body_top,
                     cx + body_w // 2, body_top + body_h],
                 r=int(size * 0.06), fill=color)

    # 鎖梁(U 形)畫在獨立圖層,開鎖時旋轉
    shackle = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    sd = ImageDraw.Draw(shackle)
    thk = int(size * 0.055)
    r_out = int(size * 0.135)
    arc_cy = body_top - int(size * 0.02)
    bbox = [cx - r_out, arc_cy - r_out, cx + r_out, arc_cy + r_out]
    sd.arc(bbox, start=180, end=360, fill=color, width=thk)
    leg_bottom = body_top + int(size * 0.02)
    sd.line([cx - r_out, arc_cy, cx - r_out, leg_bottom], fill=color, width=thk)
    sd.line([cx + r_out, arc_cy, cx + r_out, leg_bottom], fill=color, width=thk)

    if opened:
        # 以左腳底為樞紐旋轉,呈現「開鎖」
        pivot = (cx - r_out, leg_bottom)
        shackle = shackle.rotate(35, center=pivot, resample=Image.BICUBIC)
    img.alpha_composite(shackle)
    return img


def draw_shield(size, color):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    cx = size // 2
    top = int(size * 0.20)
    w = int(size * 0.46)
    shoulder = int(size * 0.46)
    point_y = int(size * 0.82)
    pts = [
        (cx, top),
        (cx + w // 2, top + int(size * 0.06)),
        (cx + w // 2, shoulder),
        (cx, point_y),
        (cx - w // 2, shoulder),
        (cx - w // 2, top + int(size * 0.06)),
    ]
    d.polygon(pts, fill=color)
    # 綠底盾牌上挖一個勾(用背景色)→ 改成白盾 + 深色勾不易;改畫對比勾
    return img


def save_set(folder, full_bg, symbol_full, symbol_fg):
    os.makedirs(folder, exist_ok=True)
    icon = Image.new("RGBA", (W, W), full_bg)
    icon.alpha_composite(symbol_full)
    icon.convert("RGB").save(os.path.join(folder, "icon.png"))
    symbol_fg.save(os.path.join(folder, "foreground.png"))
    print("已寫入", folder)


def main():
    # vuln:紅底 + 白開鎖
    vuln_symbol = draw_padlock(W, WHITE, opened=True)
    save_set(os.path.join(HERE, "..", "apps", "vuln_agent", "assets", "icon"),
             RED, vuln_symbol, vuln_symbol)
    # secure:綠底 + 白盾牌
    sec_symbol = draw_shield(W, WHITE)
    save_set(os.path.join(HERE, "..", "apps", "secure_agent", "assets", "icon"),
             GREEN, sec_symbol, sec_symbol)


if __name__ == "__main__":
    main()
