from pathlib import Path
from bs4 import BeautifulSoup

path = Path(
    "paper_reproduction/raw/2013-10-10.html"
)

html = path.read_text(
    encoding="utf-8",
    errors="replace"
)

soup = BeautifulSoup(html, "lxml")

for tag in soup(["script", "style", "nav", "footer"]):
    tag.decompose()

text = soup.get_text("\n", strip=True)

Path(
    "paper_reproduction/raw/2013-10-10.txt"
).write_text(text, encoding="utf-8")

print(text[:5000])