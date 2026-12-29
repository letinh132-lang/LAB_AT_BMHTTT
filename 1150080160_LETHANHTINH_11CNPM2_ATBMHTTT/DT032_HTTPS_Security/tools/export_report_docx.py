"""Export the generated Vietnamese HTML report to a portable DOCX package.

Uses only the already installed BeautifulSoup/lxml stack and OOXML. It keeps
the HTML as the canonical source and embeds the referenced research figures.
"""

from __future__ import annotations

import re
import zipfile
from pathlib import Path

from bs4 import BeautifulSoup, NavigableString, Tag
from lxml import etree

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "results" / "webpki_reproduction" / "DT032_WebPKI_Research_Report.html"
OUTPUT = HTML.with_suffix(".docx")
NS = {
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "wp": "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "pic": "http://schemas.openxmlformats.org/drawingml/2006/picture",
}
W = "{" + NS["w"] + "}"


def tag(name: str, **attrs):
    return etree.Element(W + name, **{W + k: str(v) for k, v in attrs.items()})


def text_run(text: str, *, bold=False, italic=False, size=22, color=None):
    run = etree.Element(W + "r")
    props = etree.SubElement(run, W + "rPr")
    if bold:
        etree.SubElement(props, W + "b")
    if italic:
        etree.SubElement(props, W + "i")
    etree.SubElement(props, W + "sz", {W + "val": str(size)})
    etree.SubElement(props, W + "szCs", {W + "val": str(size)})
    if color:
        etree.SubElement(props, W + "color", {W + "val": color})
    node = etree.SubElement(run, W + "t")
    node.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    node.text = text
    return run


def paragraph(text: str, *, style=None, align="both", before=0, after=120,
              first_indent=0, keep=False, bold=False, size=22, color=None):
    p = etree.Element(W + "p")
    ppr = etree.SubElement(p, W + "pPr")
    if style:
        etree.SubElement(ppr, W + "pStyle", {W + "val": style})
    etree.SubElement(ppr, W + "jc", {W + "val": align})
    spacing = etree.SubElement(ppr, W + "spacing", {W + "before": str(before), W + "after": str(after), W + "line": "276", W + "lineRule": "auto"})
    if first_indent:
        etree.SubElement(ppr, W + "ind", {W + "firstLine": str(first_indent)})
    if keep:
        etree.SubElement(ppr, W + "keepNext")
    p.append(text_run(text, bold=bold, size=size, color=color))
    return p


def image_paragraph(path: Path, rid: str, cx: int, cy: int, docpr: int):
    p = etree.Element(W + "p")
    ppr = etree.SubElement(p, W + "pPr")
    etree.SubElement(ppr, W + "jc", {W + "val": "center"})
    r = etree.SubElement(p, W + "r")
    drawing = etree.SubElement(r, W + "drawing")
    inline = etree.SubElement(drawing, "{" + NS["wp"] + "}inline", distT="0", distB="0", distL="0", distR="0")
    etree.SubElement(inline, "{" + NS["wp"] + "}extent", cx=str(cx), cy=str(cy))
    etree.SubElement(inline, "{" + NS["wp"] + "}docPr", id=str(docpr), name=path.name)
    frame = etree.SubElement(inline, "{" + NS["wp"] + "}cNvGraphicFramePr")
    etree.SubElement(frame, "{" + NS["a"] + "}graphicFrameLocks", noChangeAspect="1")
    graphic = etree.SubElement(inline, "{" + NS["a"] + "}graphic")
    gd = etree.SubElement(graphic, "{" + NS["a"] + "}graphicData", uri=NS["pic"])
    pic = etree.SubElement(gd, "{" + NS["pic"] + "}pic")
    nv = etree.SubElement(pic, "{" + NS["pic"] + "}nvPicPr")
    etree.SubElement(nv, "{" + NS["pic"] + "}cNvPr", id="0", name=path.name)
    etree.SubElement(nv, "{" + NS["pic"] + "}cNvPicPr")
    fill = etree.SubElement(pic, "{" + NS["pic"] + "}blipFill")
    etree.SubElement(fill, "{" + NS["a"] + "}blip", {"{" + NS["r"] + "}embed": rid})
    stretch = etree.SubElement(fill, "{" + NS["a"] + "}stretch")
    etree.SubElement(stretch, "{" + NS["a"] + "}fillRect")
    sp = etree.SubElement(pic, "{" + NS["pic"] + "}spPr")
    xfrm = etree.SubElement(sp, "{" + NS["a"] + "}xfrm")
    etree.SubElement(xfrm, "{" + NS["a"] + "}off", x="0", y="0")
    etree.SubElement(xfrm, "{" + NS["a"] + "}ext", cx=str(cx), cy=str(cy))
    geom = etree.SubElement(sp, "{" + NS["a"] + "}prstGeom", prst="rect")
    etree.SubElement(geom, "{" + NS["a"] + "}avLst")
    return p


def plain_text(node: Tag | NavigableString) -> str:
    if isinstance(node, NavigableString):
        return str(node)
    if not isinstance(node, Tag):
        return ""
    if node.name == "br":
        return " "
    return "".join(plain_text(child) for child in node.children)


def cell_text(cell: Tag) -> str:
    return re.sub(r"\s+", " ", cell.get_text(" ", strip=True))


def main():
    soup = BeautifulSoup(HTML.read_text(encoding="utf-8"), "html.parser")
    body = etree.Element(W + "body", nsmap={"w": NS["w"], "r": NS["r"], "wp": NS["wp"], "a": NS["a"], "pic": NS["pic"]})
    rels = []
    media = []
    docpr = 1

    for section_index, section in enumerate(soup.select("body > section")):
        if section_index:
            body.append(paragraph("", after=0))
            brp = etree.Element(W + "p")
            run = etree.SubElement(brp, W + "r")
            etree.SubElement(run, W + "br", {W + "type": "page"})
            body.append(brp)
        is_cover = "cover" in (section.get("class") or [])
        for child in section.children:
            if isinstance(child, NavigableString) or not isinstance(child, Tag):
                continue
            if child.name == "h1":
                body.append(paragraph(child.get_text(" ", strip=True), style="Title" if is_cover else "Heading1", align="center" if is_cover else "left", before=0, after=240, keep=True, bold=True, size=48 if is_cover else 34, color="153D64"))
            elif child.name in {"p", "ul"}:
                if child.name == "ul":
                    for item in child.find_all("li", recursive=False):
                        body.append(paragraph("•  " + re.sub(r"\s+", " ", item.get_text(" ", strip=True)), align="left", after=80, first_indent=180))
                    continue
                txt = re.sub(r"\s+", " ", child.get_text(" ", strip=True))
                if txt:
                    kicker = "kicker" in (child.get("class") or [])
                    status = "status" in (child.get("class") or [])
                    body.append(paragraph(txt, align="center" if is_cover else "both", after=180 if is_cover else 115, bold=kicker or status, size=26 if kicker else (24 if is_cover else 22), color="35729B" if kicker else ("7A4D00" if status else None)))
            elif child.name == "table":
                trs = child.find_all("tr")
                tbl = etree.Element(W + "tbl")
                pr = etree.SubElement(tbl, W + "tblPr")
                etree.SubElement(pr, W + "tblW", {W + "w": "9360", W + "type": "dxa"})
                borders = etree.SubElement(pr, W + "tblBorders")
                for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
                    etree.SubElement(borders, W + edge, {W + "val": "single", W + "sz": "4", W + "color": "A9B7C3"})
                ncols = max((len(tr.find_all(["td", "th"], recursive=False)) for tr in trs), default=1)
                grid = etree.SubElement(tbl, W + "tblGrid")
                for _ in range(ncols):
                    etree.SubElement(grid, W + "gridCol", {W + "w": str(9360 // ncols)})
                for row_i, tr in enumerate(trs):
                    tr_xml = etree.SubElement(tbl, W + "tr")
                    for cell in tr.find_all(["td", "th"], recursive=False):
                        tc = etree.SubElement(tr_xml, W + "tc")
                        tcpr = etree.SubElement(tc, W + "tcPr")
                        etree.SubElement(tcpr, W + "tcW", {W + "w": str(9360 // ncols), W + "type": "dxa"})
                        if row_i == 0 and cell.name == "th":
                            shd = etree.SubElement(tcpr, W + "shd", {W + "fill": "1E4F74", W + "val": "clear"})
                        pp = paragraph(cell_text(cell), align="left", after=50, bold=(row_i == 0 and cell.name == "th"), size=16, color="FFFFFF" if row_i == 0 and cell.name == "th" else None)
                        tc.append(pp)
                body.append(tbl)
            elif child.name == "figure":
                img = child.find("img")
                if img:
                    src = (img.get("src") or "").replace("\\", "/")
                    path = (HTML.parent / src).resolve()
                    if path.is_file() and path.suffix.lower() == ".png":
                        try:
                            from PIL import Image
                            with Image.open(path) as im:
                                w, h = im.size
                        except Exception:
                            w, h = 1200, 600
                        max_cx, max_cy = 5_800_000, 3_800_000
                        ratio = min(max_cx / w, max_cy / h)
                        cx, cy = int(w * ratio), int(h * ratio)
                        rid = f"rId{len(rels) + 1}"
                        media_name = f"image{len(media) + 1}.png"
                        rels.append((rid, f"media/{media_name}"))
                        media.append((path, media_name))
                        body.append(image_paragraph(path, rid, cx, cy, docpr))
                        docpr += 1
                    caption = child.find("figcaption")
                    if caption:
                        body.append(paragraph(caption.get_text(" ", strip=True), align="center", after=140, size=18, color="4D6172"))

    sect = etree.SubElement(body, W + "sectPr")
    etree.SubElement(sect, W + "pgSz", {W + "w": "11906", W + "h": "16838"})
    etree.SubElement(sect, W + "pgMar", {W + "top": "1134", W + "right": "1191", W + "bottom": "1020", W + "left": "1304", W + "header": "567", W + "footer": "567", W + "gutter": "0"})
    document = etree.Element(W + "document", nsmap={"w": NS["w"], "r": NS["r"], "wp": NS["wp"], "a": NS["a"], "pic": NS["pic"]})
    document.append(body)

    rel_root = etree.Element("{http://schemas.openxmlformats.org/package/2006/relationships}Relationships", nsmap={None: "http://schemas.openxmlformats.org/package/2006/relationships"})
    for rid, target in rels:
        etree.SubElement(rel_root, "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship", Id=rid, Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image", Target=target)
    etree.SubElement(rel_root, "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship", Id=f"rId{len(rels)+1}", Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles", Target="styles.xml")
    content_types = etree.Element("{http://schemas.openxmlformats.org/package/2006/content-types}Types", nsmap={None: "http://schemas.openxmlformats.org/package/2006/content-types"})
    etree.SubElement(content_types, "{http://schemas.openxmlformats.org/package/2006/content-types}Default", Extension="rels", ContentType="application/vnd.openxmlformats-package.relationships+xml")
    etree.SubElement(content_types, "{http://schemas.openxmlformats.org/package/2006/content-types}Default", Extension="xml", ContentType="application/xml")
    etree.SubElement(content_types, "{http://schemas.openxmlformats.org/package/2006/content-types}Default", Extension="png", ContentType="image/png")
    etree.SubElement(content_types, "{http://schemas.openxmlformats.org/package/2006/content-types}Override", PartName="/word/document.xml", ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml")
    etree.SubElement(content_types, "{http://schemas.openxmlformats.org/package/2006/content-types}Override", PartName="/word/styles.xml", ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml")
    package_rels = etree.Element("{http://schemas.openxmlformats.org/package/2006/relationships}Relationships", nsmap={None: "http://schemas.openxmlformats.org/package/2006/relationships"})
    etree.SubElement(package_rels, "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship", Id="rId1", Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument", Target="word/document.xml")
    styles = etree.fromstring(f'''<w:styles xmlns:w="{NS['w']}"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:rPr><w:b/><w:color w:val="153D64"/><w:sz w:val="34"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:rPr><w:b/><w:color w:val="153D64"/><w:sz w:val="48"/></w:rPr></w:style></w:styles>'''.encode())

    with zipfile.ZipFile(OUTPUT, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", etree.tostring(content_types, xml_declaration=True, encoding="UTF-8", standalone=True))
        zf.writestr("_rels/.rels", etree.tostring(package_rels, xml_declaration=True, encoding="UTF-8", standalone=True))
        zf.writestr("word/document.xml", etree.tostring(document, xml_declaration=True, encoding="UTF-8", standalone=True))
        zf.writestr("word/_rels/document.xml.rels", etree.tostring(rel_root, xml_declaration=True, encoding="UTF-8", standalone=True))
        zf.writestr("word/styles.xml", etree.tostring(styles, xml_declaration=True, encoding="UTF-8", standalone=True))
        for path, name in media:
            zf.write(path, f"word/media/{name}")
    print(f"Created {OUTPUT} ({OUTPUT.stat().st_size} bytes), {len(media)} embedded figures, {len(soup.select('body > section'))} report sections")


if __name__ == "__main__":
    main()
