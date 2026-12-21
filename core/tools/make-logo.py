import sys
from PIL import Image, ImageDraw, ImageFont
N=["███╗   ██╗","████╗  ██║","██╔██╗ ██║","██║╚██╗██║","██║ ╚████║","╚═╝  ╚═══╝"]
E=[' ██████╗     ██████╗ ', '██╔════██╗ ██╔════██╗', '██║      ██╗      ██║', '██║    ██╔╝██╗    ██║', '╚██████╔╝   ╚██████╔╝', ' ╚═════╝     ╚═════╝ ']
W=["██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗","██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║","██║ █╗ ██║███████║   ██║   ██║     ███████║","██║███╗██║██╔══██║   ██║   ██║     ██╔══██║","╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║"," ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝"]
M=["    ▄▄███▀▀","   ▄██▀    "," ▐██▌    * "," ▐██▌      ","  ▀██▄   · ","    ▀▀███▄▄"]
SH=[(0,255,255),(0,255,215),(0,215,215),(0,215,175),(0,175,175),(0,135,135)]
Y=[(255,255,175)]*5+[(215,215,135)]
f=ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",64)
cw=round(f.getlength("█")); l,t,r,b=f.getbbox("█"); ch=b-t
gap=1
rows=[(M[i]+"  ", N[i]+" "*gap, E[i]+" "*gap, W[i]) for i in range(6)]
cols=len("".join(rows[0]))
img=Image.new("RGBA",(cols*cw,6*ch),(0,0,0,0)); d=ImageDraw.Draw(img)
for i,(m,a,e,w) in enumerate(rows):
    x=0
    for seg,col in ((m,Y[0]),(a,SH[i]),(e,Y[i]),(w,SH[i])):
        for c in seg:
            if c!=" ": d.text((x,i*ch-t),c,font=f,fill=col)
            x+=cw
img=img.crop(img.getbbox()); img=img.resize((round(img.width*200/img.height),200),Image.LANCZOS)
img.save(sys.argv[1]); print(img.size, cw, ch)

# Optional: banner for the README – logo on a dark background with tagline (terminal look, readable in light and dark)
if len(sys.argv) > 2:
    from PIL import ImageFilter
    tag = "// scans while you sleep · read-only network audit · again and again"
    tf = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 30)
    lw, lh = img.size; pad = 56
    tw = round(tf.getlength(tag))
    W = max(lw, tw) + 2 * pad; H = lh + 48 + 40 + 2 * pad
    bg = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    m = Image.new("L", (W, H), 0); ImageDraw.Draw(m).rounded_rectangle((0, 0, W - 1, H - 1), 28, fill=255)
    bg.paste(Image.new("RGBA", (W, H), (11, 16, 24, 255)), (0, 0), m)
    x0 = (W - lw) // 2
    bg.alpha_composite(img, (x0, pad))
    ImageDraw.Draw(bg).text((x0 + round(lw * 13 / 89), pad + lh + 40), tag, font=tf, fill=(120, 134, 156))
    bg.save(sys.argv[2]); print("banner", bg.size)
