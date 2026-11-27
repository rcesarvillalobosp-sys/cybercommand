#!/usr/bin/env python3
"""
CyberCommand - Generador local de comandos de reconocimiento para Kali Linux.

Introduce IP / dominio / URL y obtén comandos listos para copiar, o exporta
un script .sh que encadena el reconocimiento (escaneo -> puertos -> servicios
-> web -> DNS). La interfaz NO ejecuta nada.

Uso autorizado únicamente (laboratorios, CTF, auditorías con permiso).
"""
from __future__ import annotations

import ipaddress
import re
import shlex
import shutil
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, font as tkfont, ttk
from urllib.parse import urlsplit, urlunsplit

# --------------------------------------------------------------------------- #
# Datos
# --------------------------------------------------------------------------- #
PLACEHOLDERS = {
    "IP": "IP_OBJETIVO",
    "DOMAIN": "DOMINIO_OBJETIVO",
    "URL": "URL_OBJETIVO",
    "DNS": "SERVIDOR_DNS",
    "PORTS": "PUERTOS",
    "OUT": "CARPETA_SALIDA",
    "WL_DIR": "WORDLIST_DIRECTORIOS",
    "WL_SUB": "WORDLIST_SUBDOMINIOS",
}
MISSING_MARKERS = tuple(PLACEHOLDERS.values())

WORDLIST_CANDIDATES = {
    "WL_DIR": [
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/dirb/wordlists/common.txt",
    ],
    "WL_SUB": [
        "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        "/usr/share/wordlists/amass/subdomains-top1mil-5000.txt",
    ],
}

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)
PORTS_RE = re.compile(r"^\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*$")
OUT_RE = re.compile(r"^[\w./-]+$")


@dataclass(frozen=True)
class Cmd:
    id: str
    category: str
    name: str
    template: str
    description: str
    tool: str | None = None   # binario a comprobar con shutil.which
    export: bool = True       # incluir en el script .sh exportado

    def render(self, values: dict[str, str]) -> str:
        return self.template.format_map(values)


COMMANDS = [
    # 00 · Preparación
    Cmd("prep", "00 · Preparación", "Crear carpeta de trabajo",
        "mkdir -p {OUT}",
        "Todos los resultados se guardan en esta carpeta.", export=False),
    Cmd("hosts", "00 · Preparación", "Añadir dominio a /etc/hosts",
        "grep -qwF '{DOMAIN}' /etc/hosts || echo '{IP} {DOMAIN}' | sudo tee -a /etc/hosts",
        "Necesario para virtual hosts (típico en HTB). Solo lo añade si aún no existe."),

    # 01 · Puertos
    Cmd("ping", "01 · Reconocimiento y puertos", "Ping + TTL",
        "ping -c 1 -W 2 {IP} | grep -oE 'ttl=[0-9]+'",
        "Comprueba conectividad. TTL≈64 → Linux, TTL≈128 → Windows.", tool="ping"),
    Cmd("nmap_all", "01 · Reconocimiento y puertos", "Nmap · todos los puertos TCP",
        "sudo nmap -p- --open -sS --min-rate 5000 -n -Pn {IP} -oG {OUT}/allPorts",
        "SYN scan de los 65535 puertos (requiere root). Salida grepable para extraer puertos.",
        tool="nmap"),
    Cmd("extract", "01 · Reconocimiento y puertos", "Extraer puertos abiertos",
        r"grep -oP '\d+(?=/open)' {OUT}/allPorts | sort -un | paste -sd, -",
        "Sustituye a la función extractPorts (no necesita alias). Pega el resultado en "
        "«Puertos» o usa «Importar allPorts».", export=False),
    Cmd("nmap_svc", "01 · Reconocimiento y puertos", "Nmap · versiones y scripts",
        "nmap -p{PORTS} -sCV -n -Pn {IP} -oN {OUT}/targeted",
        "Detecta versiones y lanza los scripts por defecto SOLO sobre los puertos abiertos.",
        tool="nmap"),
    Cmd("nmap_udp", "01 · Reconocimiento y puertos", "Nmap · UDP top 100",
        "sudo nmap -sU --top-ports 100 --open -n -Pn {IP} -oN {OUT}/udp",
        "UDP es lento: lánzalo en otra terminal en paralelo (SNMP, TFTP, DNS…).",
        tool="nmap"),

    # 02 · Web
    Cmd("whatweb", "02 · Web", "WhatWeb",
        "whatweb -a 3 {URL} | tee {OUT}/whatweb.txt",
        "Identifica tecnologías, CMS y versiones visibles.", tool="whatweb"),
    Cmd("headers", "02 · Web", "Cabeceras HTTP",
        "curl -skI {URL}",
        "Servidor, cookies y redirecciones (-k ignora certificados autofirmados).", tool="curl"),
    Cmd("gobuster", "02 · Web", "Gobuster · directorios y archivos",
        "gobuster dir -u {URL} -w {WL_DIR} -x php,txt,html -t 50 -k -q -o {OUT}/gobuster.txt",
        "Enumera rutas y archivos .php/.txt/.html con 50 hilos.", tool="gobuster"),
    Cmd("ferox", "02 · Web", "Feroxbuster · recursivo",
        "feroxbuster -u {URL} -w {WL_DIR} -k -q -o {OUT}/ferox.txt",
        "Igual que gobuster pero entra recursivamente en los directorios encontrados.",
        tool="feroxbuster"),
    Cmd("vhost", "02 · Web", "ffuf · subdominios (vhost)",
        "ffuf -u {URL} -H 'Host: FUZZ.{DOMAIN}' -w {WL_SUB} -ac -t 100 -o {OUT}/vhosts.json",
        "Descubre virtual hosts. -ac calibra y filtra la respuesta por defecto automáticamente.",
        tool="ffuf"),

    # 03 · DNS
    Cmd("dig", "03 · DNS", "Registros básicos",
        'for t in A AAAA MX NS TXT SOA; do echo "== $t"; dig @{DNS} {DOMAIN} $t +short; done',
        "Consulta los registros principales en una sola orden.", tool="dig"),
    Cmd("axfr", "03 · DNS", "Transferencia de zona AXFR",
        "dig @{DNS} {DOMAIN} AXFR | tee {OUT}/axfr.txt",
        "Solo funciona si el servidor la permite. Suele revelar subdominios ocultos.", tool="dig"),
]

TOOL_AVAILABLE = {c.tool: shutil.which(c.tool) is not None for c in COMMANDS if c.tool}


# --------------------------------------------------------------------------- #
# Lógica (sin dependencias de la interfaz → testeable)
# --------------------------------------------------------------------------- #
def first_existing(paths: list[str]) -> str | None:
    return next((p for p in paths if Path(p).is_file()), None)


def detect_wordlists() -> dict[str, str]:
    return {key: first_existing(paths) or PLACEHOLDERS[key]
            for key, paths in WORDLIST_CANDIDATES.items()}


def _parse_ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def compute_values(ip: str, domain: str, url: str, dns: str, ports: str, out: str
                   ) -> tuple[dict[str, str], set[str]]:
    """Valida las entradas y devuelve (valores para las plantillas, campos con error)."""
    values = dict(PLACEHOLDERS)
    errors: set[str] = set()

    if ip:
        parsed = _parse_ip(ip)
        if parsed:
            values["IP"] = parsed
        else:
            errors.add("ip")

    if domain:
        if DOMAIN_RE.match(domain) and not _parse_ip(domain):
            values["DOMAIN"] = domain.lower().rstrip(".")
        else:
            errors.add("domain")

    if url:
        parts = urlsplit(url if "://" in url else "http://" + url)
        if parts.scheme in ("http", "https") and parts.hostname:
            clean = urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), parts.query, ""))
            values["URL"] = shlex.quote(clean)
            host = parts.hostname
            if values["DOMAIN"] == PLACEHOLDERS["DOMAIN"] and not _parse_ip(host) and DOMAIN_RE.match(host):
                values["DOMAIN"] = host
        else:
            errors.add("url")

    if values["URL"] == PLACEHOLDERS["URL"]:
        if values["DOMAIN"] != PLACEHOLDERS["DOMAIN"]:
            values["URL"] = f"http://{values['DOMAIN']}"
        elif values["IP"] != PLACEHOLDERS["IP"]:
            host = values["IP"]
            values["URL"] = f"http://[{host}]" if ":" in host else f"http://{host}"

    if dns:
        parsed = _parse_ip(dns)
        if parsed:
            values["DNS"] = parsed
        else:
            errors.add("dns")
    elif values["IP"] != PLACEHOLDERS["IP"]:
        values["DNS"] = values["IP"]

    if ports:
        compact = ports.replace(" ", "")
        if PORTS_RE.match(compact):
            values["PORTS"] = compact
        else:
            errors.add("ports")

    if out:
        if OUT_RE.match(out):
            values["OUT"] = out.rstrip("/") or out
        else:
            errors.add("out")

    return values, errors


def ports_from_nmap(text: str) -> str:
    """Extrae puertos abiertos de una salida de nmap (formato -oG o normal)."""
    found = set(re.findall(r"(\d{1,5})/open", text))
    found |= set(re.findall(r"^(\d{1,5})/(?:tcp|udp)\s+open\b", text, re.MULTILINE))
    return ",".join(sorted(found, key=int))


def is_incomplete(command: str) -> bool:
    return any(marker in command for marker in MISSING_MARKERS)


def build_script(commands: list[Cmd], values: dict[str, str]) -> tuple[str, int]:
    """Genera un script bash que encadena los comandos. Devuelve (script, nº omitidos)."""
    ids = {c.id for c in commands}
    vals = dict(values)
    auto_ports = vals["PORTS"] == PLACEHOLDERS["PORTS"] and "nmap_all" in ids
    if auto_ports:
        vals["PORTS"] = "$PORTS"   # se rellena en tiempo de ejecución tras el escaneo

    lines = [
        "#!/usr/bin/env bash",
        "# Generado por CyberCommand. Revísalo antes de ejecutarlo. Uso autorizado únicamente.",
        "set -uo pipefail",
        "step() { printf '\\n\\033[1;32m[+] %s\\033[0m\\n' \"$1\"; }",
        f"mkdir -p {vals['OUT']}",
    ]
    skipped = 0
    for cmd in commands:
        if not cmd.export:
            continue
        rendered = cmd.render(vals)
        lines.append("")
        lines.append(f"step {shlex.quote(cmd.name)}")
        if is_incomplete(rendered):
            lines.append(f"# [faltan datos] {rendered}")
            skipped += 1
            continue
        lines.append(rendered)
        if cmd.id == "nmap_all" and auto_ports:
            lines += [
                rf"PORTS=$(grep -oP '\d+(?=/open)' {vals['OUT']}/allPorts | sort -un | paste -sd, -)",
                '[ -n "$PORTS" ] || { echo "[-] No hay puertos abiertos"; exit 1; }',
                'echo "[+] Puertos abiertos: $PORTS"',
            ]
    lines.append("")
    lines.append(f"step 'Terminado. Resultados en {vals['OUT']}/'")
    return "\n".join(lines) + "\n", skipped


# --------------------------------------------------------------------------- #
# Interfaz
# --------------------------------------------------------------------------- #
# Identidad: runbook impreso. Papel gris frío, tinta negra, resaltador amarillo y marcas de uso autorizado.
BG = "#e6e8e9"
PANEL = "#ffffff"
INPUT = "#f4f5f3"
FG = "#121314"
MUTED = "#5c6064"
ACCENT = "#121314"
HIGHLIGHT = "#ffe45c"
WARN = "#a35200"
ERROR = "#c62828"
BTN = "#121314"
BTN_ALT = "#dcdfe1"
LINE = "#c4c8cb"
CODE_BG = "#f1f2ef"

FIELDS = [  # clave, etiqueta, ejemplo, fila, columna
    ("ip", "IP objetivo", "10.129.121.12", 0, 0),
    ("domain", "Dominio / host", "bank.htb", 0, 1),
    ("url", "URL (opcional)", "https://bank.htb:8443", 0, 2),
    ("dns", "Servidor DNS (vacío = IP)", "10.129.121.12", 1, 0),
    ("ports", "Puertos (vacío = auto en script)", "22,80,443", 1, 1),
    ("out", "Carpeta de resultados", "recon", 1, 2),
]


class Card:
    __slots__ = ("cmd", "frame", "text", "badge", "desc", "haystack", "current")


class CyberCommandApp:
    DEBOUNCE_MS = 150

    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("CyberCommand · Generador de comandos")
        root.geometry("1100x820")
        root.minsize(820, 600)
        root.configure(bg=BG)

        self._init_fonts()
        self.wordlists = detect_wordlists()
        self.vars = {key: tk.StringVar() for key, *_ in FIELDS}
        self.vars["out"].set("recon")
        self.search_var = tk.StringVar()
        self.entries: dict[str, tk.Entry] = {}
        self.cards: list[Card] = []
        self.headers: dict[str, tk.Label] = {}
        self.visible: list[Card] = []
        self.values: dict[str, str] = {}
        self._refresh_job = None
        self._status_job = None
        self._wrap = 0

        self._build()
        self._build_cards()
        for var in (*self.vars.values(), self.search_var):
            var.trace_add("write", self._schedule_refresh)
        self._refresh()

    # ---- construcción ---------------------------------------------------- #
    def _init_fonts(self):
        families = set(tkfont.families(self.root))
        sans = next((f for f in ("Bahnschrift", "DejaVu Sans Condensed", "DejaVu Sans", "Segoe UI", "Helvetica") if f in families), "TkDefaultFont")
        mono = next((f for f in ("Cascadia Mono", "DejaVu Sans Mono", "Consolas", "Courier New") if f in families), "TkFixedFont")
        self.f_base = (sans, 10)
        self.f_small = (sans, 9)
        self.f_bold = (sans, 10, "bold")
        self.f_head = (sans, 11, "bold")
        self.f_title = (sans, 22, "bold")
        self.f_mono = (mono, 10)

    def _button(self, parent, text, command, primary=False):
        return tk.Button(parent, text=text, command=command, bg=BTN if primary else BTN_ALT,
                         fg="white" if primary else FG, activebackground=HIGHLIGHT, activeforeground=FG,
                         relief="flat", padx=12, pady=5, cursor="hand2", font=self.f_small,
                         highlightthickness=1, highlightbackground=FG, bd=0)

    def _build(self):
        # Marca de uso autorizado, como en un documento clasificado
        tk.Label(self.root, text="USO AUTORIZADO ÚNICAMENTE  ·  LABORATORIO O AUDITORÍA CON PERMISO ESCRITO",
                 bg=FG, fg="white", font=(self.f_small[0], 9, "bold"), pady=4).pack(fill="x")

        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=18, pady=(14, 6))
        left = tk.Frame(header, bg=BG)
        left.pack(side="left", fill="x", expand=True)
        tk.Label(left, text="Runbook de reconocimiento", bg=BG, fg=MUTED, font=(self.f_small[0], 9, "bold")).pack(anchor="w")
        tk.Label(left, text="CyberCommand", bg=BG, fg=FG, font=self.f_title).pack(anchor="w")
        missing = [t for t, ok in TOOL_AVAILABLE.items() if not ok]
        sub = "Arma los comandos de cada etapa a partir del objetivo"
        if missing:
            sub += f" · No encontrados en PATH: {', '.join(missing)}"
        tk.Label(left, text=sub, bg=BG, fg=MUTED, font=self.f_small).pack(anchor="w")
        # Sello: la herramienta solo genera texto
        tk.Label(header, text="NO EJECUTA\nNADA", bg=BG, fg=ERROR, font=(self.f_small[0], 10, "bold"),
                 justify="center", padx=10, pady=4, highlightthickness=2, highlightbackground=ERROR).pack(side="right", padx=(10, 0))

        fields = tk.Frame(self.root, bg=PANEL, padx=12, pady=10, highlightthickness=1, highlightbackground=FG)
        fields.pack(fill="x", padx=18, pady=6)
        for col in range(3):
            fields.columnconfigure(col, weight=1, uniform="f")
        for key, label, example, row, col in FIELDS:
            box = tk.Frame(fields, bg=PANEL)
            box.grid(row=row, column=col, sticky="ew", padx=6, pady=4)
            tk.Label(box, text=f"{label}  ·  ej. {example}", bg=PANEL, fg=MUTED,
                     font=self.f_small).pack(anchor="w")
            entry = tk.Entry(box, textvariable=self.vars[key], bg=INPUT, fg=FG, insertbackground=FG,
                             relief="flat", font=self.f_mono, highlightthickness=1,
                             highlightbackground=LINE, highlightcolor=FG)
            entry.pack(fill="x", ipady=6, pady=(3, 0))
            self.entries[key] = entry

        actions = tk.Frame(fields, bg=PANEL)
        actions.grid(row=2, column=0, columnspan=3, sticky="ew", padx=6, pady=(10, 0))
        self._button(actions, "Importar allPorts…", self._import_ports_file).pack(side="left")
        self._button(actions, "Puertos desde portapapeles", self._import_ports_clipboard).pack(side="left", padx=6)
        self._button(actions, "Limpiar", self._clear).pack(side="left")
        self._button(actions, "Exportar script .sh…", self._export, primary=True).pack(side="right")
        self._button(actions, "Copiar visibles", self._copy_all, primary=True).pack(side="right", padx=6)

        search = tk.Frame(self.root, bg=BG)
        search.pack(fill="x", padx=18, pady=(6, 2))
        tk.Label(search, text="Filtrar:", bg=BG, fg=MUTED, font=self.f_base).pack(side="left")
        tk.Entry(search, textvariable=self.search_var, bg=PANEL, fg=FG, insertbackground=FG,
                 relief="flat", font=self.f_base, highlightthickness=1, highlightbackground=LINE,
                 highlightcolor=FG).pack(side="left", fill="x", expand=True, padx=(10, 0), ipady=5)

        self.status = tk.Label(self.root, text="Revisa cada comando antes de ejecutarlo.", bg=FG, fg=HIGHLIGHT,
                               font=self.f_small, anchor="w", padx=18, pady=4)
        self.status.pack(side="bottom", fill="x")

        container = tk.Frame(self.root, bg=BG)
        container.pack(fill="both", expand=True, padx=18, pady=(4, 6))
        self.canvas = tk.Canvas(container, bg=BG, highlightthickness=0)
        scrollbar = ttk.Scrollbar(container, orient="vertical", command=self.canvas.yview)
        self.list_frame = tk.Frame(self.canvas, bg=BG)
        self.list_frame.bind("<Configure>",
                             lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas_window = self.canvas.create_window((0, 0), window=self.list_frame, anchor="nw")
        self.canvas.configure(yscrollcommand=scrollbar.set)
        self.canvas.bind("<Configure>", self._on_canvas_resize)
        self.canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        # Windows/macOS usan <MouseWheel>; Linux/X11 (Kali) usa Button-4/5.
        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.root.bind_all(seq, self._on_wheel)

    def _build_cards(self):
        """Los widgets se crean UNA vez; al escribir solo se actualiza su texto."""
        for cmd in COMMANDS:
            if cmd.category not in self.headers:
                # Título de etapa subrayado con resaltador
                self.headers[cmd.category] = tk.Label(self.list_frame, text=f" {cmd.category} ", bg=HIGHLIGHT,
                                                      fg=FG, font=self.f_head)
            card = Card()
            card.cmd = cmd
            card.current = ""
            card.haystack = " ".join((cmd.category, cmd.name, cmd.description, cmd.template)).lower()
            card.frame = tk.Frame(self.list_frame, bg=PANEL, padx=10, pady=8, highlightthickness=1,
                                  highlightbackground=LINE)

            top = tk.Frame(card.frame, bg=PANEL)
            top.pack(fill="x")
            tk.Label(top, text=cmd.name, bg=PANEL, fg=FG, font=self.f_bold).pack(side="left")
            card.badge = tk.Label(top, text="", bg=PANEL, fg=WARN, font=self.f_small)
            card.badge.pack(side="left", padx=10)
            self._button(top, "Copiar", lambda c=card: self._copy(c.current, f"Copiado: {c.cmd.name}"),
                         primary=True).pack(side="right")

            card.desc = tk.Label(card.frame, text=cmd.description, bg=PANEL, fg=MUTED,
                                 font=self.f_small, justify="left", anchor="w")
            card.desc.pack(fill="x", pady=(4, 6))
            card.text = tk.Text(card.frame, height=1, bg=CODE_BG, fg=FG, relief="flat",
                                font=self.f_mono, wrap="char", padx=8, pady=6,
                                highlightthickness=0, cursor="xterm")
            card.text.pack(fill="x")
            card.text.configure(state="disabled")
            self.cards.append(card)

    # ---- actualización --------------------------------------------------- #
    def _schedule_refresh(self, *_):
        if self._refresh_job is not None:
            self.root.after_cancel(self._refresh_job)
        self._refresh_job = self.root.after(self.DEBOUNCE_MS, self._refresh)

    def _refresh(self):
        self._refresh_job = None
        raw = {k: v.get().strip() for k, v in self.vars.items()}
        values, errors = compute_values(raw["ip"], raw["domain"], raw["url"],
                                        raw["dns"], raw["ports"], raw["out"])
        values.update(self.wordlists)
        self.values = values

        for key, entry in self.entries.items():
            color = ERROR if key in errors else LINE
            entry.configure(highlightbackground=color, highlightcolor=ERROR if key in errors else ACCENT)

        query = self.search_var.get().strip().lower()
        for child in self.list_frame.winfo_children():
            child.pack_forget()
        self.visible = []
        last_category = None

        for card in self.cards:
            command = card.cmd.render(values)
            if command != card.current:
                card.current = command
                card.text.configure(state="normal", height=max(1, min(4, len(command) // 110 + 1)))
                card.text.delete("1.0", "end")
                card.text.insert("1.0", command)
                card.text.configure(state="disabled")

            if query and query not in card.haystack:
                continue
            if card.cmd.category != last_category:
                last_category = card.cmd.category
                self.headers[last_category].pack(anchor="w", pady=(12, 4))
            card.frame.pack(fill="x", pady=4)

            notes = []
            if card.cmd.tool and not TOOL_AVAILABLE.get(card.cmd.tool, True):
                notes.append(f"⚠ {card.cmd.tool} no instalado")
            if is_incomplete(command):
                notes.append("● faltan datos")
            card.badge.configure(text="   ".join(notes))
            self.visible.append(card)

        if errors:
            self._set_status("Campos en rojo no válidos: se usan marcadores en su lugar.", ERROR, 0)

    def _on_canvas_resize(self, event):
        self.canvas.itemconfigure(self.canvas_window, width=event.width)
        wrap = max(200, event.width - 40)
        if abs(wrap - self._wrap) > 20:
            self._wrap = wrap
            for card in self.cards:
                card.desc.configure(wraplength=wrap)

    def _on_wheel(self, event):
        if event.num == 4:
            step = -1
        elif event.num == 5:
            step = 1
        else:
            step = -1 if event.delta > 0 else 1
        self.canvas.yview_scroll(step * 3, "units")

    # ---- acciones -------------------------------------------------------- #
    def _set_status(self, text, color=ACCENT, timeout=3000):
        # La barra de estado es negra: se usan tonos claros equivalentes
        on_dark = {ACCENT: HIGHLIGHT, WARN: "#ffb35c", ERROR: "#ff7b72"}.get(color, color)
        self.status.configure(text=text, fg=on_dark)
        if self._status_job is not None:
            self.root.after_cancel(self._status_job)
            self._status_job = None
        if timeout:
            self._status_job = self.root.after(timeout, lambda: self.status.configure(text=""))

    def _copy(self, text, message="Copiado"):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._set_status(message)

    def _copy_all(self):
        if not self.visible:
            self._set_status("No hay comandos visibles.", WARN)
            return
        self._copy("\n".join(c.current for c in self.visible),
                   f"Copiados {len(self.visible)} comandos.")

    def _apply_ports(self, text, source):
        ports = ports_from_nmap(text)
        if ports:
            self.vars["ports"].set(ports)
            self._set_status(f"Puertos desde {source}: {ports}")
        else:
            self._set_status(f"No se encontraron puertos abiertos en {source}.", WARN)

    def _import_ports_file(self):
        out = self.values.get("OUT", "")
        start = out if Path(out).is_dir() else "."
        path = filedialog.askopenfilename(title="Selecciona la salida de nmap (allPorts)",
                                          initialdir=start)
        if not path:
            return
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self._set_status(f"No se pudo leer el archivo: {exc}", ERROR)
            return
        self._apply_ports(text, Path(path).name)

    def _import_ports_clipboard(self):
        try:
            text = self.root.clipboard_get()
        except tk.TclError:
            self._set_status("El portapapeles está vacío.", WARN)
            return
        self._apply_ports(text, "el portapapeles")

    def _export(self):
        if self.values["OUT"] == PLACEHOLDERS["OUT"]:
            self._set_status("Indica una carpeta de resultados válida.", ERROR)
            return
        if not self.visible:
            self._set_status("No hay comandos visibles para exportar.", WARN)
            return
        path = filedialog.asksaveasfilename(title="Guardar script", defaultextension=".sh",
                                            initialfile="recon.sh",
                                            filetypes=[("Bash", "*.sh"), ("Todos", "*.*")])
        if not path:
            return
        script, skipped = build_script([c.cmd for c in self.visible], self.values)
        try:
            Path(path).write_text(script, encoding="utf-8", newline="\n")
            Path(path).chmod(0o755)
        except OSError as exc:
            self._set_status(f"No se pudo guardar: {exc}", ERROR)
            return
        extra = f" ({skipped} comentados por faltar datos)" if skipped else ""
        self._set_status(f"Script guardado en {path}{extra}. Ejecuta: bash {Path(path).name}", timeout=8000)

    def _clear(self):
        for key, var in self.vars.items():
            var.set("recon" if key == "out" else "")
        self.search_var.set("")


def main():
    root = tk.Tk()
    CyberCommandApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
