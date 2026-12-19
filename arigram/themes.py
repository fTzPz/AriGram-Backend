"""Generate data-only palettes. No paths, URLs, templates or scripts from clients."""
from typing import Annotated
from pydantic import BaseModel, ConfigDict, StringConstraints

Color = Annotated[str, StringConstraints(pattern=r"^#[0-9a-fA-F]{6}$")]


class Palette(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    accent: Color
    surface: Color
    bubble: Color

    @staticmethod
    def ink(rgb: str) -> str:
        channels = [int(rgb[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = [v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4 for v in channels]
        return "#000000" if .2126 * r + .7152 * g + .0722 * b > .179 else "#ffffff"

    def export(self) -> dict:
        foreground = self.ink(self.surface)
        outgoing = self.ink(self.bubble)
        button = self.ink(self.accent)
        desktop = {
            "windowBg": self.surface, "windowFg": foreground,
            "activeButtonBg": self.accent, "activeButtonFg": button,
            "msgOutBg": self.bubble, "historyTextOutFg": outgoing,
            "msgInBg": self.surface, "historyTextInFg": foreground,
        }
        android = {
            "windowBackgroundWhite": self.surface, "windowBackgroundWhiteBlackText": foreground,
            "actionBarDefault": self.accent, "actionBarDefaultTitle": button, "actionBarDefaultIcon": button,
            "chat_outBubble": self.bubble, "chat_messageTextOut": outgoing,
            "chat_inBubble": self.surface, "chat_messageTextIn": foreground,
        }
        return {
            "aritheme": f"ARI1\n{self.accent}\n{self.surface}\n{self.bubble}\n",
            "attheme": "".join(f"{key}={int(rgb[1:], 16) - 16777216}\n" for key, rgb in android.items()),
            "tdesktop-palette": "".join(f"{key}: {rgb};\n" for key, rgb in desktop.items()),
        }
