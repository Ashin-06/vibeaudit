"""UI, UX and accessibility checks for React/Next components and HTML pages: missing alt text and labels,
mouse-only click targets, dead controls, unconfirmed destructive actions, hydration traps, effects without
cleanup, missing loading or error states, placeholder content, missing metadata or error pages, and internal
links to pages that do not exist."""
from __future__ import annotations

import posixpath
import re
from typing import Callable, Dict, List, Set

from .files import Project, SourceFile
from .guard import GUARD, finditer
from .lexer import match_close
from .model import Finding

Emit = Callable[[Finding], None]

SKIP_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|stories|storybook|mocks?|__mocks__|fixtures?|examples?|demos?|docs?|benchmarks?)/|\.stories\.|\.test\.|\.spec\.")
JSX_EXT = re.compile(r"\.(?:jsx|tsx)$")
SFC_EXT = re.compile(r"\.(?:vue|svelte)$")
# Vue (@click, v-on:click) and Svelte (on:click, Svelte 5 onclick) event attributes, with optional modifiers
SFC_CLICK = re.compile(r"(?:@click|v-on:click|\bon:click|\bonclick)(?:\.[\w.]+)?\s*=")
SFC_KEYBOARD = re.compile(r"(?:@key(?:down|up|press)|v-on:key\w+|\bon:key\w+|\bonkey\w+)(?:\.[\w.]+)?\s*=|(?<![\w-]):?role\s*=|\btabindex\s*=")
SFC_TAG = re.compile(r"<(div|span|li|td|tr|p|section|article|img|input|select|textarea|a)\b[^<>]{0,3000}>")
SFC_EMPTY = re.compile(r"""(?:@click|v-on:click|\bon:click|\bonclick)(?:\.[\w.]+)?\s*=\s*["{]\s*\(\s*\w*\s*\)\s*=>\s*(?:\{\s*\}|console\.log\([^()]{0,200}\))\s*["}]""")
SFC_DESTRUCTIVE = re.compile(r"""(?:@click|v-on:click|\bon:click|\bonclick)(?:\.[\w.]+)?\s*=\s*["{]\s*(?:\(\s*\w*\s*\)\s*=>\s*)?((?:handle|on)?(?:[Dd]elete|[Dd]estroy|[Pp]urge|[Ww]ipe)\w*)\b""")
SFC_INDEX_KEY = re.compile(r"""v-for\s*=\s*["']\s*\(\s*\w+\s*,\s*(\w+)\s*\)\s+(?:in|of)\s+(\w+)[^"']*["'][^<>]{0,400}?:key\s*=\s*["']\s*\1\s*["']"""
                           r"""|\{#each\s+(\w+)\s+as\s+\w+\s*,\s*(\w+)\s*\(\s*\4\s*\)\s*\}""")
SFC_MOUNT = re.compile(r"\bonMount(?:ed)?\s*\(")
SFC_CLEANUP = re.compile(r"\bon(?:Unmounted|BeforeUnmount|Destroy|Deactivated)\s*\(")
MARKUP_EXT = re.compile(r"\.(?:html?|vue|svelte|astro|jinja2?|j2|hbs|ejs)$")
TAG = re.compile(r"<(img|Image|input|select|textarea|div|span|li|td|tr|p|section|article|a|button)\b")
NON_INTERACTIVE = {"div", "span", "li", "td", "tr", "p", "section", "article", "img"}
EMPTY_HANDLER = re.compile(r"""\bonClick\s*=\s*\{\s*(?:\(\s*\w*\s*\)|\w+)\s*=>\s*(?:\{\s*\}|\{\s*console\.log\([^()]{0,200}\)\s*;?\s*\}|console\.log\([^()]{0,200}\))\s*\}""")
DESTRUCTIVE = re.compile(r"""\bon(?:Click|Select|Press)\s*=\s*\{\s*(?:\(\s*\w*\s*\)\s*=>\s*)?(?:void\s+)?(?:await\s+)?((?:handle|on)?(?:[Dd]elete|[Dd]estroy|[Pp]urge|[Ww]ipe)\w*)\b""")
# a handler that only stops the event from reaching a parent is not a control
SWALLOW_ONLY = re.compile(r"""\bonClick\s*=\s*\{\s*\(?\s*(\w+)\s*\)?\s*=>\s*\{?\s*(?:\1\s*\.\s*(?:stopPropagation|preventDefault)\s*\(\s*\)\s*;?\s*){1,2}\}?\s*\}""")
# a full-screen overlay behind a modal or drawer that closes it on click: the dialog has its own close control
BACKDROP = re.compile(r"\binset-0\b|\b(?:fixed|absolute)\b[^\"'`]{0,300}?\bh-full\s+w-full\b"
                      r"|\bh-full\s+w-full\b[^\"'`]{0,300}?\b(?:fixed|absolute)\b")  # bounded: linear on long class lists
CLOSE_HANDLER = re.compile(
    r"(?i)\bonClick\s*=\s*\{\s*(?:\(\s*\w*\s*\)\s*=>\s*\{?\s*)?(?:[\w$.]+\.)?(?:set\w*\(\s*(?:false|null)\s*\)|\w*(?:close|toggle|dismiss|hide)\w*)"
)
CONFIRMATION = re.compile(r"(?i)\bconfirm\s*\(|AlertDialog|Dialog|Modal|Popconfirm|useConfirm|Confirm\w*|\bundo\b|DropdownMenu|ContextMenu")
INDEX_KEY = re.compile(r"\.map\(\s*\(\s*\w+\s*,\s*(\w+)\s*\)\s*=>")
CLOCK_IN_JSX = re.compile(r"<[A-Za-z][^<>]{0,300}>[^<>{}]{0,200}\{[^{}]{0,200}\b(Math\.random\(\)|Date\.now\(\)|new Date\(\)\.(?:toLocale\w*|get(?!FullYear)\w+)\(|crypto\.randomUUID\(\)|window\.inner(?:Width|Height)\b)")
SUBSCRIBE = re.compile(r"\bsetInterval\s*\(|\.addEventListener\s*\(|\.subscribe\s*\(|\bnew\s+(?:WebSocket|EventSource)\s*\(|\bonSnapshot\s*\(|\.onAuthStateChange\s*\(|\.channel\s*\(")
FETCH = re.compile(r"\bfetch\s*\(|\baxios(?:\.\w+)?\s*\(|\.from\s*\(\s*['\"]\w+['\"]\s*\)\s*\.\s*select\s*\(")
LOADING = re.compile(r"(?i)loading|pending|isFetching|skeleton|spinner|suspense|status\s*===?\s*['\"]")
ERROR_STATE = re.compile(r"\bcatch\b|\.catch\s*\(|\berror\b|isError|onError|setError|ErrorBoundary")
LOREM = re.compile(r"(?i)\blorem ipsum\b|\bdolor sit amet\b")
HREF = re.compile(r"""(?:\bhref\s*=\s*\{?\s*|\brouter\s*\.\s*(?:push|replace)\s*\(\s*|\bredirect\s*\(\s*|\bnavigate\s*\(\s*)(["'`])(/[^"'`\s?#]*)(?:[?#][^"'`\s]*)?\1""")
# an image whose box is fixed some other way: Tailwind size or aspect classes, inline style, fill layout
CSS_SIZE = re.compile(r"(?i)(?:^|[;\s])(?:width|height|aspect-ratio)\s*:")
IMG_IN_CLASS = re.compile(r"\.([\w-]{1,80})[ \t]{0,20}>?[ \t]{0,20}img\s{0,20}\Z")  # bounded: used on selector tails
SELF_IMG_CLASS = re.compile(r"(?:\bimg)?\.([\w-]{1,80})\s{0,20}\Z")
TEMPLATE_DIRECTIVE_RE = re.compile(r"\{[%#{][^}]{0,200}\}")
_CSS_EXPLICIT_WIDTH = re.compile(
    r"(?i)(?:^|[;\s])width[ \t]*:[ \t]*(?=\S)(?!auto\b|inherit\b|initial\b|unset\b|fit-content\b|max-content\b|min-content\b)[^;]{1,40}"
)
_CSS_EXPLICIT_HEIGHT = re.compile(
    r"(?i)(?:^|[;\s])height[ \t]*:[ \t]*(?=\S)(?!auto\b|inherit\b|initial\b|unset\b|fit-content\b|max-content\b|min-content\b)[^;]{1,40}"
)
_CSS_ASPECT = re.compile(r"(?i)(?:^|[;\s])aspect-ratio\s*:")
_TW_W_RE = re.compile(r"\bw-(?:\d|\[)")
_TW_H_RE = re.compile(r"\bh-(?:\d|\[)")
_TW_BOX_RE = re.compile(r"\b(?:size|aspect)-[\w\[/]")


def _css_decl_fixes_box(decls: str) -> bool:
    return bool((_CSS_EXPLICIT_WIDTH.search(decls) and _CSS_EXPLICIT_HEIGHT.search(decls)) or _CSS_ASPECT.search(decls))


def _tw_fixes_box(text: str) -> bool:
    return bool((_TW_W_RE.search(text) and _TW_H_RE.search(text)) or _TW_BOX_RE.search(text))
_CLOSE_DROPDOWN_POS_RE = re.compile(r"\b(?:absolute|fixed)\b")
_CLOSE_DROPDOWN_Z_RE = re.compile(r"\bz-\d+\b")
_HOVER_TRIGGER_RE = re.compile(r"\bon(?:Pointer|Mouse)Enter\s*=")
_TOUCH_GUARD_RE = re.compile(r"\bisCoarsePointer\b|pointer:\s*coarse")
_VUE_TEMPLATE_BLOCK_RE = re.compile(r"(?s)<template[^>]*>(.*)</template>")
_VUE_SCRIPT_PROPS_RE = re.compile(r"\b(?:defineProps|defineEmits|props\s*:)")
_VUE_INHERIT_FALSE_RE = re.compile(r"\binheritAttrs\s*:\s*false\b")
OPEN_TAG = re.compile(r"<[A-Za-z][\w.-]{0,40}\b[^<>]{0,2000}(?<!/)>")
SIZED = re.compile(r"\b(?:width|height)\s*=|\bfill\b|\bstyle\s*=|\b(?:w|h|size|aspect)-[\w\[/]|\bsizes\s*="
                   # a CSS-module class (className={styles.avatar}): the stylesheet sets the size
                   r"|\bclassName\s*=\s*\{\s*(?:styles|classes|css|s|style)\s*(?:\.|\[)")
# a visible focus style that replaces the removed outline
FOCUS_REPLACEMENT = re.compile(r"\b(?:focus|focus-visible|focus-within|peer-focus|group-focus)[\w-]*:(?!outline-none|outline-hidden|outline-0)[\w\[\]/.#-]+|\bring-\d|\bsr-only\b")
OUTLINE_NONE = re.compile(r"(?<![\w:-])(?:focus:|focus-visible:)?outline-(?:none|0)(?![\w-])")
CLASS_CALL = re.compile(r"\b(?:cn|cva|clsx|twMerge|classNames|cx)\s*\(")
# popovers, menu items and collapsibles (Radix, cmdk): their open or selected state is what the user sees
STATE_STYLED = re.compile(r"\b(?:data-\[[\w=\"'-]+\]|aria-selected|aria-expanded):")
TEXT_FIELD_CLASSES = re.compile(r"\bplaceholder[:-]|\bresize-none\b|\bprose\b|\bfile:")
CSS_BLOCK = re.compile(r"\{([^{}]{0,2000})\}")
FIELD_ERROR = re.compile(r"\{\s*(?:form(?:State)?\.)?errors?\??\.[\w?.]+\s*&&\s*\(?\s*<(?:p|span|div|small)\b")
ERROR_ANNOUNCED = re.compile(r"aria-describedby|aria-errormessage|aria-live|role\s*=\s*[\"']alert|FormMessage|ErrorMessage|FieldError|helperText")
ASSET_REF = re.compile(
    r"""(?:\b(?:src|href|poster)\s*=\s*\{?\s*|\burl\(\s*)(["'])(/[\w./@-]+\.(?:png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|mp4|webm|pdf))\1""")
PAGE_FILE = re.compile(r"(?:^|/)(?:src/)?app/(.*?)/?(?:page|route)\.(?:jsx?|tsx?|mdx?)$")
PAGES_FILE = re.compile(r"(?:^|/)(?:src/)?pages/(.+)\.(?:jsx?|tsx?|mdx?)$")


def tag_end(bare: str, start: int) -> int:
    """Offset just past the `>` that closes the JSX/HTML tag opened at `start`, or -1."""
    depth = 0
    for j in range(start + 1, min(len(bare), start + 4000)):
        c = bare[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c == ">" and depth <= 0 and bare[j - 1] != "=":
            return j + 1
        elif c == "<" and depth <= 0:
            return -1
    return -1


_CLOSE_WRAPPER_RE = re.compile(r"</(?:div|section|li|tr|td|label|form|fieldset|article)\b")
_PROG_FOCUS_RE = re.compile(r"\baria-activedescendant\b")
_LANDMARK_PROG_TAG_RE = re.compile(r"^<(?:main|h[1-6]|article|section)\b")
_NEG_TABINDEX_RE = re.compile(r"""\btabIndex\s*=\s*(?:\{\s*-1\s*\}|["']-1["'])""")


def _exempt_focus_element(code: str, lo: int, hi: int, start: int, end: int) -> bool:
    elem_start = code.rfind("<", lo, start)
    elem_start = elem_start if elem_start >= 0 else lo
    tag_close = code.find(">", end, hi)
    tag_close = tag_close if tag_close >= 0 else end
    elem = code[elem_start:tag_close]
    if _PROG_FOCUS_RE.search(elem) or (_LANDMARK_PROG_TAG_RE.match(elem) and _NEG_TABINDEX_RE.search(elem)):
        return True
    parent_ctx = code[max(lo, elem_start - 300):elem_start]
    last_fw = parent_ctx.rfind("focus-within:")
    return last_fw >= 0 and not _CLOSE_WRAPPER_RE.search(parent_ctx[last_fw:])


_SFC_CLOSE_CLICK = re.compile(
    r"""(?i)(?:@click|v-on:click|on:click)(?:\.[\w.]+)?\s*=\s*["'][^"']*(?:=\s*false|close|dismiss|hide)"""
)
_SLOT_WRAPPER_BODY = re.compile(r"^\s*<slot\b[^<>]*(?:/>|>\s*</slot>)\s*$", re.I)


def _is_jsx_unaccessible_click(name: str, attrs: str, battrs: str) -> bool:
    return (
        name in NON_INTERACTIVE
        and bool(re.search(r"\bonClick\s*=", battrs))
        and not SWALLOW_ONLY.search(attrs)
        and not _is_jsx_backdrop(attrs, battrs)
        and not _is_close_dropdown_panel(attrs, False)
        and not _is_touch_only_hover_handler(attrs)
        and not re.search(r"\brole\s*=|\bonKey(?:Down|Up|Press)\s*=", battrs)
    )


def _is_jsx_backdrop(attrs: str, battrs: str) -> bool:
    return bool(BACKDROP.search(attrs) and (CLOSE_HANDLER.search(attrs) or re.search(r"\baria-hidden\b", battrs)))


def _is_close_dropdown_panel(attrs: str, is_sfc: bool) -> bool:
    if not (_CLOSE_DROPDOWN_POS_RE.search(attrs) and _CLOSE_DROPDOWN_Z_RE.search(attrs)):
        return False
    return bool(_SFC_CLOSE_CLICK.search(attrs) if is_sfc else CLOSE_HANDLER.search(attrs))


def _is_touch_only_hover_handler(attrs: str) -> bool:
    return bool(_HOVER_TRIGGER_RE.search(attrs) and _TOUCH_GUARD_RE.search(attrs))


def _is_vue_single_root_input_component(sf: SourceFile, text: str) -> bool:
    if not sf.rel.endswith(".vue") or _VUE_INHERIT_FALSE_RE.search(text):
        return False
    if not _VUE_SCRIPT_PROPS_RE.search(text):
        return False
    tm = _VUE_TEMPLATE_BLOCK_RE.search(text)
    if not tm:
        return False
    tpl = tm.group(1).strip()
    if not re.match(r"^<(?:input|select|textarea)\b", tpl):
        return False
    end = tag_end(tpl, 0)
    return end > 0 and tpl[end:].strip() in ("", "</input>", "</select>", "</textarea>")


def _jsx_var_sized(code: str, attrs: str, at: int) -> bool:
    cm = re.search(r"\bclassName\s*=\s*\{([^{}]{1,200}(?:\{[^{}]{0,200}\}[^{}]{0,200})?)\}", attrs)
    if not cm:
        return False
    expr = cm.group(1)
    if _tw_fixes_box(expr):
        return True
    before = code[:at]
    refs = set(re.findall(r"\b([A-Za-z_$][\w$]*)\b", expr))
    seen: Set[str] = set()
    frontier = [r for r in refs if len(r) >= 2 and r not in ("cn", "cx", "clsx", "twMerge", "cva", "classNames")]
    for _ in range(2):
        nxt: List[str] = []
        for name in frontier:
            if name in seen:
                continue
            seen.add(name)
            dm = re.search(
                r"\b(?:const|let|var)\s+" + re.escape(name) + r"(?:\s*:[^=\n]{1,60})?\s*=\s*(\{[\s\S]{0,1200}?\}|[^\n;]{1,400})",
                before,
            )
            if not dm:
                continue
            rhs = dm.group(1)
            if _tw_fixes_box(rhs):
                return True
            nxt.extend(
                r for r in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs)
                if len(r) >= 2 and r not in seen
            )
        frontier = nxt
        if not frontier:
            break
    return False


def _is_sfc_unaccessible_click(text: str, m: re.Match, name: str, attrs: str) -> bool:
    if name not in NON_INTERACTIVE or not SFC_CLICK.search(attrs) or SFC_KEYBOARD.search(attrs):
        return False
    if re.search(r"(?:@click|v-on:click|on:click)\.(?:self|stop)\b", attrs):
        return False
    if _is_close_dropdown_panel(attrs, True) or _is_touch_only_hover_handler(attrs):
        return False
    return not _is_sfc_backdrop_or_slot_wrapper(text, m, name, attrs)


def _is_sfc_backdrop_or_slot_wrapper(text: str, m: re.Match, name: str, attrs: str) -> bool:
    if BACKDROP.search(attrs) and _SFC_CLOSE_CLICK.search(attrs):
        return True
    if attrs.rstrip().endswith("/>"):
        return False
    close_tag = text.find(f"</{name}>", m.end(), m.end() + 400)
    if close_tag < 0:
        return False
    return bool(_SLOT_WRAPPER_BODY.match(text[m.end():close_tag]))


_FOCUS_ACTIVE_ONLY_RE = re.compile(
    r":(?:where\([^)]*:focus(?:-visible)?[^)]*\):active|focus(?:-visible)?:active|active:focus(?:-visible)?)"
)


def _is_active_or_non_keyboard_focus(selector: str) -> bool:
    focus_parts = [part for part in selector.split(",") if ":focus" in part]
    if not focus_parts:
        return True
    return all(
        ":focus:not(:focus-visible)" in part
        or bool(_FOCUS_ACTIVE_ONLY_RE.search(part))
        or bool(re.search(r":not\(\[href\]\):not\(\[tabindex\]\):focus\b", part))
        or bool(re.search(r":focus\s+span\s*\Z", part.strip()))
        for part in focus_parts
    )


def _has_companion_focus_visible(text: str, selector: str, end_pos: int) -> bool:
    after = text[end_pos:end_pos + 700]
    base = re.sub(r":focus\b.*$", "", selector.strip().split(",")[-1].strip()).strip()
    if not base:
        return False
    if ":focus-visible" in after:
        fv_re = re.compile(
            re.escape(base)
            + r":focus-visible[^{]{0,60}\{[^}]{0,400}\b(?:outline\s*:\s*(?!none\b|0\b)|box-shadow\s*:|border(?:-\w+)*\s*:|background(?:-color)?\s*:)"
        )
        if fv_re.search(after):
            return True
    if "slider-thumb" in after or "ms-thumb" in after:
        thumb_re = re.compile(
            re.escape(base)
            + r":focus::-(?:webkit-slider-thumb|moz-range-thumb|ms-thumb)[^{]{0,60}\{[^}]{0,400}\b(?:outline\s*:\s*(?!none\b|0\b)|box-shadow\s*:|border(?:-\w+)*\s*:|background(?:-color)?\s*:)"
        )
        if thumb_re.search(after):
            return True
    return False


class UiScanner:
    def __init__(self, project: Project, emit: Emit):
        self.p = project
        self.emit = emit

    def add(self, sf: SourceFile, rule: str, line: int, msg: str, sev: str = "") -> None:
        self.emit(Finding(rule, sf.rel, line, msg, sev, sf.line(line).strip()[:200]))

    def _ensure_css_size_classes(self) -> None:
        if hasattr(self, "_img_parents"):
            return
        self._img_parents: Set[str] = set()
        self._img_self_classes: Set[str] = set()
        for f in self.p.files:
            if f.rel.endswith((".css", ".scss", ".sass", ".less")) and f.text:
                # split on braces instead of a regex: each `}`-separated chunk is `selectors { declarations`
                for chunk in f.text.split("}"):
                    selectors, brace, decls = chunk.rpartition("{")
                    if brace and CSS_SIZE.search(decls):
                        fixes_box = _css_decl_fixes_box(decls)
                        for sel in selectors[-2000:].split(","):
                            tail = sel.strip()[-200:]
                            m = IMG_IN_CLASS.search(tail)
                            if m:
                                self._img_parents.add(m.group(1))
                            if fixes_box:
                                sm = SELF_IMG_CLASS.search(tail)
                                if sm:
                                    self._img_self_classes.add(sm.group(1))

    def _self_css_sized(self, attrs: str) -> bool:
        self._ensure_css_size_classes()
        if not self._img_self_classes:
            return False
        cls = re.search(r"""\bclass(?:Name)?\s*=\s*["']([^"']{0,500})""", attrs)
        if not cls:
            return False
        cleaned = TEMPLATE_DIRECTIVE_RE.sub(" ", cls.group(1))
        return bool(self._img_self_classes.intersection(cleaned.split()))

    def parent_sized(self, text: str, start: int) -> bool:
        """The <img> sits directly in an element whose class the project's CSS uses to size its images
        (`.user-avatar img { width: 100%; height: 100% }`): the box is reserved, nothing shifts."""
        self._ensure_css_size_classes()
        tags = list(OPEN_TAG.finditer(text, max(0, start - 1500), start))
        if not tags:
            return False
        parent = tags[-1].group(0)
        if re.match(r"(?i)<foreignObject\b", parent) or (
            not re.match(r"(?i)<img\b", parent) and bool(re.search(r"\bsize-(?:\d|\[)", parent))
        ):
            return True
        if not self._img_parents:
            return False
        parent_clean = TEMPLATE_DIRECTIVE_RE.sub(" ", parent)
        cls = re.search(r"""\bclass(?:Name)?\s*=\s*["'{]([^"'}]{0,500})""", parent_clean)
        if not cls:
            return False
        return bool(self._img_parents.intersection(cls.group(1).split()))

    def run(self) -> None:
        for sf in self.p.files:
            if sf.text is None or sf.is_test or SKIP_PATH.search(sf.rel):
                continue
            if JSX_EXT.search(sf.rel) or (sf.kind == "js" and re.search(r"""from\s+['"]react['"]""", sf.text)):
                GUARD.run(sf.rel, "UI checks", self._jsx, sf)
            elif SFC_EXT.search(sf.rel):
                GUARD.run(sf.rel, "UI checks", self._sfc, sf)
            elif MARKUP_EXT.search(sf.rel):
                GUARD.run(sf.rel, "UI checks", self._markup, sf)
            elif sf.rel.endswith((".css", ".scss")) and not sf.rel.endswith(".min.css") and not sf.is_vendored:
                GUARD.run(sf.rel, "UI checks", self._css, sf)
        GUARD.run("<project>", "asset links", self._assets)
        GUARD.run("<project>", "Next.js pages", self._next)

    def _is_unsized_jsx_img(self, name: str, code: str, attrs: str, start: int) -> bool:
        return (
            name == "img"
            and not SIZED.search(attrs)
            and not self.parent_sized(code, start)
            and not self._self_css_sized(attrs)
            and not _jsx_var_sized(code, attrs, start)
        )

    # ----------------------------------------------------------------- JSX
    def _jsx(self, sf: SourceFile) -> None:
        v = sf.cache.get("views")
        if v is None:
            return
        code, bare = v.code, v.bare
        next_image = bool(re.search(r"""from\s+['"]next/image['"]""", code))
        for m in finditer(TAG, bare):
            end = tag_end(bare, m.start())
            if end < 0:
                continue
            name, attrs, battrs = m.group(1), code[m.start():end], bare[m.start():end]
            if "{..." in battrs:
                continue  # spread props: the attributes come from elsewhere
            line = sf.line_at(m.start())
            if (name == "img" or (name == "Image" and next_image)) and not re.search(r"\balt\s*=", battrs):
                self.add(sf, "UI001", line, f"<{name}> has no alt text; screen readers announce the file name or nothing.")
            if self._is_unsized_jsx_img(name, code, attrs, m.start()):
                self.add(sf, "UI014", line, "<img> has no width and height, so the page jumps when the image loads.")
            if _is_jsx_unaccessible_click(name, attrs, battrs):
                self.add(sf, "UI002", line, f"<{name} onClick> cannot be reached or used with the keyboard.")
            if name in ("input", "select", "textarea") and self._unlabeled(attrs, battrs, bare, m.start()):
                self.add(sf, "UI003", line, f"<{name}> has no label, aria-label or id that a <label> could point to.")
            if name == "a" and re.search(r"""\bhref\s*=\s*["']#["']""", attrs) and not re.search(r"\bonClick\s*=", battrs):
                self.add(sf, "UI004", line, "Link with href=\"#\" and no click handler does nothing.")
        for m in finditer(EMPTY_HANDLER, code):
            self.add(sf, "UI004", sf.line_at(m.start()), "This control's click handler does nothing (empty or only logs).")
        if not CONFIRMATION.search(code):
            m_dest = DESTRUCTIVE.search(code)
            if m_dest:
                self.add(sf, "UI006", sf.line_at(m_dest.start()), f"`{m_dest.group(1)}` runs straight from a click, with no confirmation or undo.")
        self._index_keys(sf, code, bare)
        if self.p.js_deps(sf.rel) & {"next", "@remix-run/react", "gatsby"}:
            for m in finditer(CLOCK_IN_JSX, code):
                self.add(sf, "UI007", sf.line_at(m.start(1)),
                         f"`{m.group(1)}` in server-rendered markup gives a different value on the client: hydration mismatch.")
        self._effects(sf, code, bare)
        self._lorem(sf, code)
        m_err = FIELD_ERROR.search(code)
        if m_err and not ERROR_ANNOUNCED.search(code):
            self.add(sf, "UI015", sf.line_at(m_err.start()), "The field error is shown but not linked to its input, so screen readers do not announce it.")
        self._focus_classes(sf, code)

    def _focus_classes(self, sf: SourceFile, code: str) -> None:
        """Tailwind `outline-none` in a class list with no focus style near it."""
        seen: Set[int] = set()
        for m in finditer(OUTLINE_NONE, code):
            line = sf.line_at(m.start())
            if line in seen:
                continue
            # the class list is the string literal around the match (bounded: long lists stay linear)
            lo, hi = max(0, m.start() - 1500), min(len(code), m.end() + 1500)
            start = max(code.rfind(q, lo, m.start()) for q in "\"'`")
            start = start if start >= 0 else lo
            ends = [e for e in (code.find(q, m.end(), hi) for q in "\"'`") if e >= 0]
            end = min(ends) if ends else hi
            # cn("... outline-none", "focus-visible:ring-2"): the other arguments of the same call count too
            call = max((c.end() for c in CLASS_CALL.finditer(code, lo, start)), default=-1)
            if call >= 0 and ")" not in code[call:start]:
                close = code.find(")", end, hi)
                end = close if close >= 0 else hi
            classes = code[start:end]
            tags = re.findall(r"<([A-Za-z][\w.]*)", code[lo:start])
            if FOCUS_REPLACEMENT.search(classes) or STATE_STYLED.search(classes) or TEXT_FIELD_CLASSES.search(classes) \
                    or (tags and tags[-1].lower() in ("input", "textarea")) \
                    or re.search(r"\beditorProps\b|\bcontentEditable\b", code[max(lo, start - 300):start]):
                continue  # replaced, styled by its selected/open state, or a text field whose caret shows the focus
            if _exempt_focus_element(code, lo, hi, start, end):
                continue  # programmatic focus target, composite widget, or focus-within parent
            if tags and re.search(r"(?:Content|List|Popup|Positioner|Panel|Drawer|Dialog|Modal|Overlay|Portal|Viewport)$", tags[-1]) and "Tabs" not in tags[-1]:
                continue  # a dialog, popover, drawer, or list container: focus moves to the controls inside it
            seen.add(line)
            self.add(sf, "UI016", line, "The focus outline is removed and no other focus style replaces it.")

    def _css(self, sf: SourceFile) -> None:
        if re.search(r"(?i)(?:^|/)(?:wwwroot/lib|vendor|node_modules|ckeditor)/|bootstrap|normalize", sf.rel):
            return  # vendored stylesheet library
        if re.search(
            r"(?is)/\*!?(?:[^*]|\*(?!/)){0,500}\b(?:Hope\s*UI|AdminLTE|Tabler|CoreUI|iqonic\.design|This file contains the styling for Template|CKSource|ckeditor\.com)\b",
            (sf.text or "")[:800],
        ):
            return  # vendored UI theme stylesheet
        text = re.sub(r"/\*[\s\S]*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), sf.text or "")
        for m in finditer(CSS_BLOCK, text):
            # the selector is what stands between the previous block or declaration and this brace
            head = text[max(0, m.start() - 500):m.start()]
            selector = head[max(head.rfind("}"), head.rfind("{"), head.rfind(";")) + 1:]
            if _is_active_or_non_keyboard_focus(selector) \
                    or re.search(r"\b(?:input|textarea|select)\b|\[contenteditable", selector):
                continue  # not a focus rule, preserves keyboard focus-visible, active press only, or text field with caret
            if re.search(r"(?i)(?:^|[\s,>+~])(?:h[1-6]|dialog|main|section|article|body)\s*:focus"
                         r"|\b(?:modal|drawer|dialog|popup|overlay|panel)\b[^,{]{0,60}:focus"
                         r"|\[(?:role=['\"]?dialog|tabindex=['\"]?-1)|\.no-outline\b", selector):
                continue  # container or heading focused programmatically, not a tab stop
            body = m.group(1)
            if re.search(r"\boutline\s*:\s*(?:none|0)\b", body) and "@apply" not in body and not re.search(
                    r"\b(?:box-shadow|border(?:-\w+)*|background(?:-color)?|text-decoration|color|fill(?:-opacity)?|stroke(?:-width)?|opacity)\s*:", body):
                if _has_companion_focus_visible(text, selector, m.end()):
                    continue
                self.add(sf, "UI016", sf.line_at(m.start()), "The focus outline is removed and no other focus style replaces it.")

    @staticmethod
    def _unlabeled(attrs: str, battrs: str, bare: str, at: int) -> bool:
        if re.search(r"""\btype\s*=\s*["'](?:hidden|submit|button|reset|image|file)["']""", attrs):
            return False  # file inputs are almost always hidden behind a labelled button
        if re.search(r"""\btabIndex\s*=\s*\{\s*-1\s*\}|\baria-hidden\b|\shidden(?:\s|=|/|>)""", attrs):
            return False
        if re.search(r"\b(?:aria-label|aria-labelledby|id|title|label)\s*=", battrs) or re.search(r"""\bv-bind\s*=\s*["']\$attrs["']""", attrs):
            return False
        before = bare[max(0, at - 600):at]
        opened, closed = before.rfind("<label"), before.rfind("</label")
        return not (opened >= 0 and opened > closed)

    def _index_keys(self, sf: SourceFile, code: str, bare: str) -> None:
        # The bug needs both: items that keep their own state (fields) and a list that loses or reorders items.
        state = dict(re.findall(r"\[\s*(\w+)\s*,\s*(set\w+)\s*\]\s*=\s*(?:React\.)?useState", code))
        for m in finditer(INDEX_KEY, code):
            owner = re.search(r"(\w+)\s*\??$", code[max(0, m.start() - 60):m.start()])
            setter = state.get(owner.group(1)) if owner else None
            close = match_close(bare, code.index("(", m.start()))
            body = code[m.end():close if close > 0 else m.end() + 600]
            if (owner and setter and re.search(r"\bkey\s*=\s*\{\s*" + re.escape(m.group(1)) + r"\s*\}", body)
                    and re.search(r"<(?:input|textarea|select)\b|defaultValue|defaultChecked|contentEditable", body)
                    and re.search(re.escape(setter) + r"\s*\([^;]{0,200}\.(?:filter|splice|sort|toSorted|reverse|unshift)\s*\(", code)):
                self.add(sf, "UI005", sf.line_at(m.start()),
                         f"Items of `{owner.group(1)}` hold input state, are removed or reordered, and use the array index as key.")

    def _effects(self, sf: SourceFile, code: str, bare: str) -> None:
        fetch_effect = None
        for m in finditer(r"\buseEffect\s*\(", bare):
            close = match_close(bare, m.end() - 1)
            if close < 0:
                continue
            body = code[m.end():close]
            sub = SUBSCRIBE.search(body)
            # `() => store.subscribe(...)` returns the unsubscribe function, which React runs as the cleanup
            if sub and not re.search(r"\breturn\b", bare[m.end():close]) and not re.match(r"\s*\(\s*\)\s*=>(?!\s*\{)", body):
                self.add(sf, "UI008", sf.line_at(m.start()),
                         f"The effect starts `{sub.group(0).strip(' (.')}` but never cleans it up; it leaks and runs twice.")
            if fetch_effect is None and FETCH.search(body):
                fetch_effect = m.start()
        if fetch_effect is not None:
            # a hook can signal loading with an empty initial value; only components must render it
            checks = (("loading", LOADING), ("error", ERROR_STATE)) if JSX_EXT.search(sf.rel) else (("error", ERROR_STATE),)
            missing = [what for what, rx in checks if not rx.search(code)]
            if missing:
                self.add(sf, "UI009", sf.line_at(fetch_effect),
                         f"Data is fetched with no {' or '.join(missing)} state; users see a blank or stale screen.")

    def _lorem(self, sf: SourceFile, text: str) -> None:
        m = LOREM.search(text)
        if m:
            self.add(sf, "UI010", sf.line_at(m.start()), "Placeholder text (lorem ipsum) is still in the UI.")

    # ------------------------------------------------- Vue and Svelte files
    def _sfc(self, sf: SourceFile) -> None:
        """Single-file components: the markup checks, plus the template and script checks the JSX path does,
        with Vue (@click, v-for, onMounted) and Svelte (on:click, {#each}, onMount) syntax."""
        self._markup(sf)
        text = re.sub(r"(?s)<!--.*?-->", lambda m: re.sub(r"[^\n]", " ", m.group(0)), sf.text or "")
        for m in finditer(SFC_TAG, text):
            name, attrs = m.group(1), m.group(0)
            line = sf.line_at(m.start())
            if _is_sfc_unaccessible_click(text, m, name, attrs):  # backdrop or slot wrapper
                self.add(sf, "UI002", line, f"<{name}> with a click handler cannot be reached or used with the keyboard.")
            if name in ("input", "select", "textarea") and self._unlabeled(attrs, attrs, text, m.start()) \
                    and not _is_vue_single_root_input_component(sf, text):
                self.add(sf, "UI003", line, f"<{name}> has no label, aria-label or id that a <label> could point to.")
            if name == "a" and re.search(r"""\bhref\s*=\s*["']#["']""", attrs) and not SFC_CLICK.search(attrs):
                self.add(sf, "UI004", line, "Link with href=\"#\" and no click handler does nothing.")
        for m in finditer(SFC_EMPTY, text):
            self.add(sf, "UI004", sf.line_at(m.start()), "This control's click handler does nothing (empty or only logs).")
        if not CONFIRMATION.search(text):
            m_sfc = SFC_DESTRUCTIVE.search(text)
            if m_sfc:
                self.add(sf, "UI006", sf.line_at(m_sfc.start()), f"`{m_sfc.group(1)}` runs straight from a click, with no confirmation or undo.")
        for m in finditer(SFC_INDEX_KEY, text):
            items = m.group(2) or m.group(3)
            body = text[m.end():m.end() + 1500]
            if re.search(r"<(?:input|textarea|select)\b|v-model|bind:value", body) and re.search(
                    r"\b" + re.escape(items) + r"\s*(?:\.value\s*)?(?:\.splice\s*\(|=\s*" + re.escape(items) + r"(?:\.value)?\s*\.\s*(?:filter|toSorted|reverse)\s*\()", text):
                self.add(sf, "UI005", sf.line_at(m.start()),
                         f"Items of `{items}` hold input state, are removed or reordered, and use the list index as key.")
        mounted = None
        for m in finditer(SFC_MOUNT, text):
            close = text.find("\n})", m.end())  # the hook's body ends at the first `})` at the start of a line
            body = text[m.end():close if close > 0 else m.end() + 3000]
            sub = SUBSCRIBE.search(body)
            if sub and not SFC_CLEANUP.search(text) and not re.search(r"\breturn\s*(?:\(\s*\)\s*=>|function|\w+)", body):
                self.add(sf, "UI008", sf.line_at(m.start()),
                         f"`{sub.group(0).strip(' (.')}` is started on mount but never stopped; it leaks and keeps running.")
            if mounted is None and FETCH.search(body):
                mounted = m.start()
        if mounted is not None:
            missing = [what for what, rx in (("loading", LOADING), ("error", ERROR_STATE)) if not rx.search(text)]
            if missing:
                self.add(sf, "UI009", sf.line_at(mounted), f"Data is fetched with no {' or '.join(missing)} state; users see a blank or stale screen.")
        self._focus_classes(sf, text)

    # -------------------------------------------------------------- markup
    def _markup(self, sf: SourceFile) -> None:
        # HTML and template comments are never rendered; blank them keeping offsets (and so line numbers)
        text = re.sub(r"(?s)<!--.*?-->|\{%-?\s*comment\b.*?\{%-?\s*endcomment\s*-?%\}|\{#.*?#\}",
                      lambda m: re.sub(r"[^\n]", " ", m.group(0)), sf.text or "")
        for m in finditer(r"<img\b[^<>]{0,2000}>", text):
            if not re.search(r"\balt\s*=|:alt\s*=|\{\.\.\.|v-bind", m.group(0)):
                self.add(sf, "UI001", sf.line_at(m.start()), "<img> has no alt text; screen readers announce the file name or nothing.")
            if not SIZED.search(m.group(0)) and not re.search(r"\bclass\s*=|\{\.\.\.|v-bind|:(?:width|style|class)\s*=", m.group(0)) \
                    and not self.parent_sized(text, m.start()):
                self.add(sf, "UI014", sf.line_at(m.start()), "<img> has no width and height, so the page jumps when the image loads.")
        self._lorem(sf, text)
        html = re.search(r"(?i)<html\b", text)
        folder = sf.rel.rsplit("/", 1)[0] if "/" in sf.rel else ""
        app_root = re.sub(r"/?(?:public|src)$", "", folder)
        is_entry = re.search(r"(?:^|/)index\.html?$", sf.rel) and self.p.get(f"{app_root}/package.json".lstrip("/")) is not None
        if html and is_entry and not re.search(r"""(?i)<meta[^<>]{0,300}name\s*=\s*["']viewport""", text):
            self.add(sf, "UI012", sf.line_at(html.start()), "The page has no viewport meta tag, so phones render it as a zoomed-out desktop page.")

    # ------------------------------------------------------------- project
    def _assets(self) -> None:
        """src / href / url() pointing at a file under public/ that is not there."""
        roots: Dict[str, Set[str]] = {}
        every = [f.rel for f in self.p.files] + sorted(self.p.binary)
        for rel in every:
            m = re.search(r"(?:^|/)public/", rel)
            if m:
                roots.setdefault(rel[:m.start()], set()).add("/" + rel[m.end():])
        if not roots:
            return
        # files next to the app router (app/favicon.ico, app/icon.png) are served from the root too
        served = {"/" + rel.rsplit("/", 1)[-1] for rel in every if re.search(r"(?:^|/)app/[^/]+$", rel)}
        # Rails: Propshaft and Sprockets serve app/assets/<dir>/x and resolve `url('/x')` in CSS to it
        served |= {"/" + m.group(1) for rel in every for m in [re.search(r"(?:^|/)app/assets/(?:images|fonts|builds)/(.+)$", rel)] if m}
        for f in self.p.files:
            if f.text is None or f.is_test or SKIP_PATH.search(f.rel) or re.search(r"(?:^|/)public/", f.rel) or not (
                    f.kind in ("js", "html") or f.rel.endswith((".css", ".scss"))):
                continue
            app = max((a for a in roots if f.rel.startswith(a)), key=len, default=None)
            if app is None:
                continue
            v = f.cache.get("views")
            code = v.code if v is not None else (f.text or "")
            for m in finditer(ASSET_REF, code):
                path = m.group(2)
                if path in roots[app] or path in served or path.startswith(("/_next/", "/api/", "/static/", "/assets/", "/media/")):
                    continue
                self.add(f, "UI017", f.line_at(m.start()), f"`{path}` is not in the public folder, so it will fail to load.")

    def _next(self) -> None:
        # react-router and other SPA apps also have src/pages/, so only Next.js projects are mapped
        files = [f for f in self.p.files if not f.is_test and "next" in self.p.js_deps(f.rel)]
        app_pages = [f for f in files if PAGE_FILE.search(f.rel) and f.rel.rsplit("/", 1)[-1].startswith("page.")]
        layouts = [f for f in files if re.search(r"(?:^|/)(?:src/)?app/layout\.(?:jsx?|tsx?)$", f.rel)]
        for layout in layouts:
            base = layout.rel.rsplit("/", 1)[0]
            if len([f for f in app_pages if f.rel.startswith(base + "/")]) >= 3 and not any(
                    re.search(r"(?:^|/)(?:global-)?error\.(?:jsx?|tsx?)$", f.rel) and f.rel.startswith(base + "/") for f in files):
                self.add(layout, "UI011", 1, "The app has no error.tsx, so a thrown error shows Next.js's bare error screen.")
            text = layout.text or ""
            if not re.search(r"export\s+(?:const\s+metadata\b|(?:async\s+)?function\s+generateMetadata\b)|<title\b|<head\b", text):
                self.add(layout, "UI012", 1, "The root layout exports no metadata, so pages have no title or description.")
        self._links(files)

    def _links(self, files: List[SourceFile]) -> None:
        routes: List[List[str]] = []
        for f in files:
            m = PAGE_FILE.search(f.rel)
            if m:
                parts = [s for s in m.group(1).split("/") if s and not (s.startswith("(") and s.endswith(")")) and not s.startswith("@")]
                if any(s.startswith("_") for s in parts):
                    continue
                routes.append(parts)
                continue
            m = PAGES_FILE.search(f.rel)
            if m and not m.group(1).split("/")[-1].startswith("_"):
                parts = m.group(1).split("/")
                routes.append(parts[:-1] if parts[-1] == "index" else parts)
        if len(routes) < 2:
            return
        config = " ".join(f.text or "" for f in files if re.search(r"(?:^|/)next\.config\.\w+$", f.rel))
        if re.search(r"\b(?:rewrites|redirects|basePath|i18n)\b", config) or any(re.search(r"(?:^|/)(?:src/)?(?:middleware|proxy)\.[jt]s$", f.rel) for f in files):
            return  # paths can be rewritten outside the file tree
        public: Set[str] = {"/" + f.rel.split("public/", 1)[1] for f in self.p.files if "public/" in f.rel}
        for f in files:
            if f.kind != "js" or SKIP_PATH.search(f.rel):
                continue
            v = f.cache.get("views")
            code = v.code if v is not None else (f.text or "")
            for m in finditer(HREF, code):
                path = posixpath.normpath(m.group(2)) if m.group(2) != "/" else "/"
                if "${" in m.group(0) or path in public or "." in path.rsplit("/", 1)[-1]:
                    continue
                segs = [s for s in path.split("/") if s]
                if not any(self._match(r, segs) for r in routes):
                    self.add(f, "UI013", f.line_at(m.start()), f"Link to `{m.group(2)}`, but no page or route handles that path.")

    @staticmethod
    def _match(route: List[str], segs: List[str]) -> bool:
        i = 0
        for r in route:
            if r.startswith("[[...") or r.startswith("[..."):
                return r.startswith("[[") or i < len(segs)
            if i >= len(segs):
                return False
            if not (r.startswith("[") or r == segs[i]):
                return False
            i += 1
        return i == len(segs)
