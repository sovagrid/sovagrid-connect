# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Edit the ordered SSH route before launching the existing OpenSSH transport."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from .theme import ThemeManager
from .keygen import GeneratedKey

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .ssh_route import MAX_SSH_HOPS, SSHJumpHost, _host, _port, display_ssh_endpoint
from .keygen_dialog import KeyGenerationDialog


def _grab_on_show(window: tk.Toplevel) -> None:
    def on_show(event: tk.Event[tk.Misc]) -> None:
        if event.widget is window:
            window.grab_set()

    window.bind("<Map>", on_show, add=True)


def preview_ssh_route(hops: tuple[SSHJumpHost, ...], host: str, port: str) -> str:
    try:
        target = display_ssh_endpoint(_host(host, "host"), _port(int(port), "port"))
    except ValueError:
        target = "адрес и порт цели"
    return " → ".join(("Этот компьютер", *(display_ssh_endpoint(hop.host, hop.port) for hop in hops), target))


class SSHRouteDialog:
    def __init__(self, parent: tk.Tk | tk.Toplevel, theme: ThemeManager,
                 hops: Sequence[SSHJumpHost], target_host: str, target_port: str,
                 on_apply: Callable[[tuple[SSHJumpHost, ...], int | None], None], *, guided: bool) -> None:
        self.theme = theme
        self.hops = list(hops)
        self.target_host = target_host
        self.target_port = target_port
        self.on_apply = on_apply
        self.guided = guided
        self.window = tk.Toplevel(parent)
        self.window.title("Мастер SSH-маршрута" if guided else "SSH-маршрут · Расширенная форма")
        self.window.transient(parent)
        self.theme.style_window(self.window)
        self.window.columnconfigure(0, weight=1)
        self.window.rowconfigure(0, weight=1)

        body = ttk.Frame(self.window, padding=16)
        body.grid(sticky="nsew")
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)
        ttk.Label(body, wraplength=530, text="В главном окне указывается конечный сервер. "
                  "Здесь добавляются машины, через которые Connect до него доберётся. "
                  "Первый переход должен быть доступен с этого компьютера, каждый следующий — с предыдущего.").grid(
                      row=0, column=0, sticky="w", pady=(0, 8))

        table = ttk.Frame(body)
        table.grid(row=1, column=0, sticky="nsew")
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        columns = ("number", "address", "user", "key")
        self.list = ttk.Treeview(table, columns=columns, show="headings", height=6, selectmode="browse")
        for column, label, width in zip(columns, ("№", "Адрес", "Пользователь", "Ключ"), (42, 190, 116, 93)):
            self.list.heading(column, text=label)
            self.list.column(column, width=width, stretch=column == "address")
        self.list.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(table, orient="vertical", command=self.list.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.list.configure(yscrollcommand=scrollbar.set)
        self.list.bind("<<TreeviewSelect>>", self._refresh_controls)
        self.list.bind("<Double-Button-1>", lambda event: self._edit_selected() if self.list.identify_row(event.y) else None)

        actions = ttk.Frame(body)
        actions.grid(row=2, column=0, sticky="w", pady=(8, 12))
        self.buttons = {}
        for key, title, action in (
            ("add", "Добавить переход…", self._edit_node), ("edit", "Изменить…", self._edit_selected),
            ("up", "Выше", lambda: self._move(-1)), ("down", "Ниже", lambda: self._move(1)),
            ("remove", "Убрать", self._remove),
        ):
            button = ttk.Button(actions, text=title, command=action)
            button.pack(side="left", padx=(0, 4))
            self.buttons[key] = button

        tunnel = ttk.LabelFrame(body, text="Готовый обратный туннель", padding=10)
        tunnel.grid(row=3, column=0, sticky="ew")
        using_reverse = bool(self.hops and self.target_host == "127.0.0.1")
        self.reverse = tk.BooleanVar(self.window, value=using_reverse)
        self.reverse_port = tk.StringVar(self.window, value=self.target_port if using_reverse else "")
        ttk.Checkbutton(tunnel, variable=self.reverse, command=self._refresh_controls,
                        text="Домашний сервер доступен через обратный туннель").grid(sticky="w")
        ttk.Label(tunnel, text="Порт туннеля на последнем переходе").grid(row=1, column=0, sticky="w", pady=(7, 0))
        self.port = ttk.Entry(tunnel, textvariable=self.reverse_port, width=8, state="disabled")
        self.port.grid(row=1, column=1, sticky="w", pady=(7, 0))
        ttk.Label(tunnel, text="Например, для SSH-службы VPS на порту 22 и туннеля -R 2222:localhost:22 "
                  "укажите 22 в переходе VPS и 2222 здесь. Целью станет 127.0.0.1 на VPS. "
                  "Введите реквизиты домашнего сервера в главном окне.",
                  wraplength=490).grid(row=2, column=0, columnspan=2, sticky="w", pady=(7, 0))
        self.preview = tk.StringVar(self.window)
        self.reverse_port.trace_add("write", self._refresh_preview)
        ttk.Label(body, textvariable=self.preview, wraplength=520).grid(
            row=4, column=0, sticky="w", pady=(10, 0))
        footer = ttk.Frame(body)
        footer.grid(row=5, column=0, sticky="e", pady=(12, 0))
        ttk.Button(footer, text="Применить маршрут", command=self._apply).pack(side="left", padx=(0, 6))
        ttk.Button(footer, text="Отмена", command=self.window.destroy).pack(side="left")
        self.window.bind("<Escape>", lambda _event: self.window.destroy())
        self._refresh()
        _grab_on_show(self.window)

    def _selected(self) -> int | None:
        selected = self.list.selection()
        return int(selected[0]) if selected else None

    def _refresh(self, selected: int | None = None) -> None:
        self.list.delete(*self.list.get_children())
        for index, hop in enumerate(self.hops):
            self.list.insert("", "end", iid=str(index), values=(index + 1, display_ssh_endpoint(hop.host, hop.port),
                             hop.user, "Файл" if hop.identity else "OpenSSH"))
        if selected is not None:
            self.list.selection_set(str(selected))
            self.list.see(str(selected))
        self._refresh_controls()

    def _refresh_controls(self, _event: object=None) -> None:
        index = self._selected()
        availability = {"add": len(self.hops) < MAX_SSH_HOPS, "edit": index is not None,
                        "remove": index is not None, "up": index is not None and index > 0,
                        "down": index is not None and index + 1 < len(self.hops)}
        for name, enabled in availability.items():
            self.buttons[name].configure(state="normal" if enabled else "disabled")
        self.port.configure(state="normal" if self.reverse.get() else "disabled")
        self._refresh_preview()

    def _refresh_preview(self, *_args: object) -> None:
        host, port = self.target_host, self.target_port
        if self.reverse.get():
            if not self.hops:
                self.preview.set("Добавьте VPS, на котором слушает порт обратного туннеля.")
                return
            host, port = "127.0.0.1", self.reverse_port.get()
        self.preview.set(preview_ssh_route(tuple(self.hops), host, port))

    def _remove(self) -> None:
        index = self._selected()
        if index is not None:
            del self.hops[index]
            self._refresh(min(index, len(self.hops) - 1) if self.hops else None)

    def _move(self, offset: int) -> None:
        index = self._selected()
        if index is not None and 0 <= index + offset < len(self.hops):
            self.hops.insert(index + offset, self.hops.pop(index))
            self._refresh(index + offset)

    def _edit_selected(self) -> None:
        index = self._selected()
        if index is not None:
            self._edit_node(index)

    def _edit_node(self, index: int | None = None) -> None:
        number = len(self.hops) if index is None else index
        node = SSHJumpHost("", "") if index is None else self.hops[index]
        previous = "вашего устройства" if not number else display_ssh_endpoint(
            self.hops[number - 1].host, self.hops[number - 1].port)
        editor = tk.Toplevel(self.window)
        editor.transient(self.window)
        editor.title(f"SSH-переход {number + 1}")
        self.theme.style_window(editor)
        body = ttk.Frame(editor, padding=16)
        body.grid(sticky="ew")
        editor.columnconfigure(0, weight=1)
        body.columnconfigure(1, weight=1)
        ttk.Label(body, text=f"Укажите IP или DNS-имя, доступное с {previous}. "
                  "Пользователь и порт должны относиться к этому переходу. Для стандартного SSH порт — 22.",
                  wraplength=480).grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
        fields = {}
        for row, (key, label, initial) in enumerate((
            ("host", "IP или DNS-имя перехода", node.host), ("user", "SSH-пользователь перехода", node.user),
            ("port", "Порт SSH", str(node.port)), ("identity", "Файл ключа (необязательно)", node.identity or ""),
            ("host_key_alias", "Имя ключа в known_hosts", node.host_key_alias or ""),
        ), 1):
            value = tk.StringVar(editor, value=initial)
            fields[key] = value
            if key != "host_key_alias" or not self.guided or initial:
                ttk.Label(body, text=label).grid(row=row, column=0, sticky="w", pady=3)
                ttk.Entry(body, textvariable=value, width=30).grid(
                    row=row, column=1, sticky="ew", padx=(8, 0), pady=3)

        def choose_key() -> None:
            selected = filedialog.askopenfilename(parent=editor, title="Выберите приватный SSH-ключ этого узла")
            if selected:
                fields["identity"].set(selected)

        def create_key() -> None:
            def on_created(_target: str, key: GeneratedKey) -> None:
                fields["identity"].set(str(key.private_path))

            dialog = KeyGenerationDialog(editor, self.theme, "jump_identity", on_created, editor.grab_set)
            _grab_on_show(dialog.window)

        key_buttons = ttk.Frame(body)
        key_buttons.grid(row=4, column=2, padx=(8, 0))
        ttk.Button(key_buttons, text="Выбрать…", command=choose_key).pack(side="left")
        ttk.Button(key_buttons, text="Создать…", command=create_key).pack(side="left", padx=(4, 0))
        if self.guided:
            ttk.Label(body, text="Оставьте ключ пустым, чтобы использовать OpenSSH. "
                      "При необходимости Connect запросит пароль и сверку ключа узла.", wraplength=480).grid(
                row=6, column=0, columnspan=3, sticky="w", pady=(8, 0))

        def close() -> None:
            editor.destroy()
            self.window.grab_set()

        def save() -> None:
            values = {name: variable.get().strip() for name, variable in fields.items()}
            try:
                hop = SSHJumpHost(values["host"], values["user"], int(values["port"]),
                                  values["identity"] or None, values["host_key_alias"] or None).validated(number + 1)
            except (ValueError, OSError) as error:
                messagebox.showerror("Проверьте SSH-узел", str(error), parent=editor)
                return
            if index is None:
                self.hops.append(hop)
            else:
                self.hops[index] = hop
            self._refresh(number)
            close()

        controls = ttk.Frame(body)
        controls.grid(row=7, column=0, columnspan=3, sticky="e", pady=(10, 0))
        ttk.Button(controls, text="Сохранить узел", command=save).pack(side="left", padx=(0, 6))
        ttk.Button(controls, text="Отмена", command=close).pack(side="left")
        editor.protocol("WM_DELETE_WINDOW", close)
        editor.bind("<Escape>", lambda _event: close())
        _grab_on_show(editor)

    def _apply(self) -> None:
        port = None
        if self.reverse.get():
            if not self.hops:
                messagebox.showerror("SSH-маршрут", "Добавьте сервер, на котором работает обратный туннель.",
                                     parent=self.window)
                return
            try:
                port = _port(int(self.reverse_port.get()), "port")
            except ValueError:
                messagebox.showerror("SSH-маршрут", "Укажите порт обратного туннеля от 1 до 65535.",
                                     parent=self.window)
                return
        self.on_apply(tuple(self.hops), port)
        self.window.destroy()
