"""Small monochrome line icons for the investigation sidebar."""
from PySide6.QtGui import QIcon, QPixmap

PATHS = (
    "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    "M2 12h5l3-8 4 16 3-8h5",
    "M12 3L2 21h20z M12 9v5 M12 17v.3",
    "M9 3h6v6H9z M2 15h6v6H2z M16 15h6v6h-6z M12 9v3 M5 15v-3h14v3",
    "M4 4h6l2 3h9v13H3V4z M7 12h10 M7 16h6",
    "M12 2l9 4v6q-1 6-9 10Q4 18 3 12V6z M8 12l3 3 5-6",
    "M5 2h10l4 4v16H5z M9 9h6 M9 13h6 M9 17h4",
    "M3 3v18h18 M7 17v-5 M12 17V5 M17 17V9",
    "M3 4h18v16H3z M3 9h18 M3 14h18 M10 9v11",
)


def nav_icon(index, color="#c2e6ee"):
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24"><path d="{PATHS[index]}" stroke="{color}" fill="none" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"/></svg>'
    image = QPixmap()
    image.loadFromData(svg.encode(), "SVG")
    return QIcon(image)
