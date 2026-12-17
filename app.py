import queue
import sqlite3
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

import config
from analyzer import ProcessAnalyzer
from collector import ProcessCollector
from models import ProcessInfo
from storage import EventStorage


# Интервал между автоматическими измерениями, в секундах.
MONITOR_INTERVAL = 3.0


# Шрифты подбираются из доступных в системе: первый найденный выигрывает.
UI_FONT_CANDIDATES = (
    "Segoe UI",
    "Ubuntu",
    "Noto Sans",
    "DejaVu Sans",
    "Liberation Sans",
    "Helvetica",
)
MONO_FONT_CANDIDATES = (
    "Consolas",
    "DejaVu Sans Mono",
    "Liberation Mono",
    "Noto Sans Mono",
    "Courier New",
)


COLORS = {
    "background": "#111827",
    "surface": "#1F2937",
    "surface_light": "#273449",
    "surface_hover": "#34445D",
    "border": "#374151",
    "text": "#F3F4F6",
    "muted": "#9CA3AF",
    "accent": "#3B82F6",
    "accent_hover": "#2563EB",
    "green": "#34D399",
    "yellow": "#FBBF24",
    "red": "#F87171",
    "red_row": "#482A33",
    "yellow_row": "#403824",
}


class ProcessMonitorApp:
    """Графический интерфейс системы обнаружения подозрительных процессов."""

    def __init__(self, root):
        self.root = root
        self.root.title("ProcessMonitor — обнаружение подозрительных процессов")

        # Окно не должно выходить за пределы небольшого экрана
        # (например, виртуальной машины).
        width = min(1400, max(900, self.root.winfo_screenwidth() - 60))
        height = min(900, max(600, self.root.winfo_screenheight() - 100))
        self.root.geometry(f"{width}x{height}")
        self.root.minsize(min(1050, width), min(700, height))
        self.root.configure(bg=COLORS["background"])

        self.ui_font = self._pick_font(UI_FONT_CANDIDATES)
        self.mono_font = self._pick_font(MONO_FONT_CANDIDATES)

        self.collector = ProcessCollector()
        self.analyzer = ProcessAnalyzer()
        self.storage = EventStorage()

        self.message_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.wake_event = threading.Event()
        self.monitor_thread = None
        self.monitoring = False
        self.run_once = False
        self.closing = False

        self.latest_processes = {}
        self.latest_results = {}

        # PID процесса, выбранного пользователем. Хранится отдельно от
        # таблицы, потому что таблица перестраивается при каждом измерении.
        self.selected_pid = None

        self._configure_styles()
        self._build_interface()

        self.root.protocol("WM_DELETE_WINDOW", self.close_application)
        self.root.after(120, self._process_queue)
        self.root.after(350, self.start_monitoring)

    # ------------------------------------------------------------------
    # Интерфейс
    # ------------------------------------------------------------------

    def _pick_font(self, candidates):
        available = set(tkfont.families(self.root))

        for family in candidates:
            if family in available:
                return family

        return candidates[-1]

    def _configure_styles(self):
        style = ttk.Style(self.root)

        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            "Treeview",
            background=COLORS["surface"],
            foreground=COLORS["text"],
            fieldbackground=COLORS["surface"],
            rowheight=27,
            borderwidth=0,
            font=(self.ui_font, 9),
        )
        style.configure(
            "Treeview.Heading",
            background=COLORS["surface_light"],
            foreground=COLORS["text"],
            relief="flat",
            borderwidth=0,
            font=(self.ui_font, 9, "bold"),
            padding=(7, 8),
        )
        style.map(
            "Treeview",
            background=[("selected", COLORS["accent"])],
            foreground=[("selected", "#FFFFFF")],
        )
        style.map(
            "Treeview.Heading",
            background=[("active", COLORS["surface_hover"])],
        )
        style.configure(
            "Vertical.TScrollbar",
            background=COLORS["surface_light"],
            troughcolor=COLORS["surface"],
            bordercolor=COLORS["surface"],
            arrowcolor=COLORS["muted"],
        )
        style.configure(
            "Horizontal.TScrollbar",
            background=COLORS["surface_light"],
            troughcolor=COLORS["surface"],
            bordercolor=COLORS["surface"],
            arrowcolor=COLORS["muted"],
        )

    def _build_interface(self):
        main = tk.Frame(self.root, bg=COLORS["background"])
        main.pack(fill="both", expand=True, padx=18, pady=16)

        # Заголовок и состояние мониторинга.
        header = tk.Frame(main, bg=COLORS["background"])
        header.pack(fill="x", pady=(0, 14))

        title_block = tk.Frame(header, bg=COLORS["background"])
        title_block.pack(side="left", fill="x", expand=True)

        tk.Label(
            title_block,
            text="ProcessMonitor",
            bg=COLORS["background"],
            fg=COLORS["text"],
            font=(self.ui_font, 22, "bold"),
        ).pack(anchor="w")

        tk.Label(
            title_block,
            text=f"Система обнаружения подозрительных процессов {config.os_label()}",
            bg=COLORS["background"],
            fg=COLORS["muted"],
            font=(self.ui_font, 10),
        ).pack(anchor="w", pady=(2, 0))

        privilege_text, privilege_ok = config.privilege_note()

        tk.Label(
            title_block,
            text=privilege_text,
            bg=COLORS["background"],
            fg=COLORS["green"] if privilege_ok else COLORS["yellow"],
            font=(self.ui_font, 9),
            wraplength=900,
            justify="left",
        ).pack(anchor="w", pady=(3, 0))

        self.status_label = tk.Label(
            header,
            text="● ОЖИДАНИЕ",
            bg=COLORS["background"],
            fg=COLORS["yellow"],
            font=(self.ui_font, 10, "bold"),
        )
        self.status_label.pack(side="right", padx=(10, 2))

        # Карточки со сводной информацией.
        stats = tk.Frame(main, bg=COLORS["background"])
        stats.pack(fill="x", pady=(0, 12))

        self.total_var = tk.StringVar(value="—")
        self.suspicious_var = tk.StringVar(value="—")
        self.scan_time_var = tk.StringVar(value="Ожидание первого измерения")

        self._create_stat_card(
            stats,
            "ОБНАРУЖЕНО ПРОЦЕССОВ",
            self.total_var,
            COLORS["accent"],
        ).pack(side="left", fill="both", expand=True, padx=(0, 8))

        self._create_stat_card(
            stats,
            "ПОДОЗРИТЕЛЬНЫЕ ПРОЦЕССЫ",
            self.suspicious_var,
            COLORS["red"],
        ).pack(side="left", fill="both", expand=True, padx=8)

        self._create_stat_card(
            stats,
            "ПОСЛЕДНЕЕ ИЗМЕРЕНИЕ",
            self.scan_time_var,
            COLORS["green"],
        ).pack(side="left", fill="both", expand=True, padx=(8, 0))

        # Панель управления.
        controls = tk.Frame(main, bg=COLORS["background"])
        controls.pack(fill="x", pady=(0, 12))

        self.start_button = self._create_button(
            controls,
            "▶ Запустить",
            self.start_monitoring,
            COLORS["accent"],
        )
        self.start_button.pack(side="left", padx=(0, 7))

        self.stop_button = self._create_button(
            controls,
            "■ Остановить",
            self.stop_monitoring,
            "#7F2938",
        )
        self.stop_button.pack(side="left", padx=7)

        self.refresh_button = self._create_button(
            controls,
            "↻ Обновить",
            self.scan_now,
            COLORS["surface_light"],
        )
        self.refresh_button.pack(side="left", padx=7)

        self.demo_button = self._create_button(
            controls,
            "Проверить правила R1–R5",
            self.run_rule_demo,
            COLORS["surface_light"],
        )
        self.demo_button.pack(side="left", padx=7)

        self.export_button = self._create_button(
            controls,
            "Экспорт CSV",
            self.export_csv,
            COLORS["surface_light"],
        )
        self.export_button.pack(side="right", padx=(7, 0))

        self.export_all_button = self._create_button(
            controls,
            "Экспорт всех процессов",
            self.export_all_processes,
            COLORS["surface_light"],
        )
        self.export_all_button.pack(side="right", padx=7)

        # Заголовок списка процессов.
        process_heading = tk.Frame(main, bg=COLORS["background"])
        process_heading.pack(fill="x", pady=(2, 7))

        tk.Label(
            process_heading,
            text="Список процессов",
            bg=COLORS["background"],
            fg=COLORS["text"],
            font=(self.ui_font, 12, "bold"),
        ).pack(side="left")

        tk.Label(
            process_heading,
            text="Порог предупреждения: S ≥ 5",
            bg=COLORS["background"],
            fg=COLORS["muted"],
            font=(self.ui_font, 9),
        ).pack(side="right")

        # Таблица процессов с полосами прокрутки.
        process_frame = tk.Frame(
            main,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        process_frame.pack(fill="both", expand=True, pady=(0, 12))
        process_frame.rowconfigure(0, weight=1)
        process_frame.columnconfigure(0, weight=1)

        process_columns = (
            "pid",
            "name",
            "cpu",
            "memory",
            "ppid",
            "parent",
            "score",
            "rules",
        )

        self.process_tree = ttk.Treeview(
            process_frame,
            columns=process_columns,
            show="headings",
            selectmode="browse",
        )

        headings = {
            "pid": ("PID", 75, "center"),
            "name": ("Имя процесса", 190, "w"),
            "cpu": ("CPU", 85, "center"),
            "memory": ("RAM", 90, "center"),
            "ppid": ("PPID", 75, "center"),
            "parent": ("Родительский процесс", 180, "w"),
            "score": ("Оценка", 75, "center"),
            "rules": ("Сработавшие правила", 180, "w"),
        }

        for column, (heading, width, anchor) in headings.items():
            self.process_tree.heading(column, text=heading)
            self.process_tree.column(
                column,
                width=width,
                minwidth=55,
                anchor=anchor,
                stretch=column in ("name", "parent", "rules"),
            )

        self.process_tree.tag_configure(
            "suspicious",
            background=COLORS["red_row"],
            foreground="#FFD5DC",
        )
        self.process_tree.tag_configure(
            "detected",
            background=COLORS["yellow_row"],
            foreground="#FFE7B0",
        )

        process_y_scroll = ttk.Scrollbar(
            process_frame,
            orient="vertical",
            command=self.process_tree.yview,
        )
        process_x_scroll = ttk.Scrollbar(
            process_frame,
            orient="horizontal",
            command=self.process_tree.xview,
        )
        self.process_tree.configure(
            yscrollcommand=process_y_scroll.set,
            xscrollcommand=process_x_scroll.set,
        )

        self.process_tree.grid(row=0, column=0, sticky="nsew")
        process_y_scroll.grid(row=0, column=1, sticky="ns")
        process_x_scroll.grid(row=1, column=0, sticky="ew")
        self.process_tree.bind(
            "<<TreeviewSelect>>",
            self._on_process_selected,
        )

        # Нижняя область: сведения о выбранном процессе и журнал.
        bottom = tk.Frame(main, bg=COLORS["background"])
        bottom.pack(fill="both", expand=False)

        details_frame = tk.Frame(
            bottom,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        details_frame.pack(side="left", fill="both", expand=True, padx=(0, 7))

        tk.Label(
            details_frame,
            text="Сведения о выбранном процессе",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(self.ui_font, 10, "bold"),
        ).pack(anchor="w", padx=10, pady=(8, 4))

        self.details_text = tk.Text(
            details_frame,
            height=6,
            wrap="word",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            insertbackground=COLORS["text"],
            relief="flat",
            borderwidth=0,
            padx=10,
            pady=5,
            font=(self.mono_font, 9),
        )
        self.details_text.pack(fill="both", expand=True)
        self._set_details("Выберите процесс в таблице, чтобы посмотреть подробную информацию.")

        alerts_frame = tk.Frame(
            bottom,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        alerts_frame.pack(side="left", fill="both", expand=True, padx=(7, 0))

        tk.Label(
            alerts_frame,
            text="Журнал предупреждений",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(self.ui_font, 10, "bold"),
        ).pack(anchor="w", padx=10, pady=(8, 4))

        alert_columns = ("time", "pid", "name", "score", "rules")
        self.alert_tree = ttk.Treeview(
            alerts_frame,
            columns=alert_columns,
            show="headings",
            height=5,
        )

        alert_headings = {
            "time": ("Время", 105),
            "pid": ("PID", 55),
            "name": ("Процесс", 125),
            "score": ("S", 45),
            "rules": ("Правила", 120),
        }
        for column, (heading, width) in alert_headings.items():
            self.alert_tree.heading(column, text=heading)
            self.alert_tree.column(column, width=width, minwidth=45, anchor="center")

        self.alert_tree.pack(fill="both", expand=True, padx=7, pady=(0, 7))
        self.alert_tree.tag_configure(
            "warning",
            background=COLORS["red_row"],
            foreground="#FFD5DC",
        )

        # Строка состояния.
        self.footer_label = tk.Label(
            main,
            text="Готово к работе. Мониторинг запускается автоматически.",
            bg=COLORS["background"],
            fg=COLORS["muted"],
            anchor="w",
            font=(self.ui_font, 9),
        )
        self.footer_label.pack(fill="x", pady=(9, 0))

        self._update_control_states()

    def _create_stat_card(self, parent, title, variable, accent):
        card = tk.Frame(
            parent,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=14,
            pady=11,
        )

        tk.Label(
            card,
            text=title,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=(self.ui_font, 8, "bold"),
        ).pack(anchor="w")

        tk.Label(
            card,
            textvariable=variable,
            bg=COLORS["surface"],
            fg=accent,
            font=(self.ui_font, 17, "bold"),
        ).pack(anchor="w", pady=(5, 0))

        return card

    def _create_button(self, parent, text, command, background):
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=background,
            fg="#FFFFFF",
            activebackground=COLORS["accent_hover"],
            activeforeground="#FFFFFF",
            disabledforeground="#7B8798",
            relief="flat",
            bd=0,
            padx=13,
            pady=9,
            cursor="hand2",
            font=(self.ui_font, 9, "bold"),
        )

    def _set_details(self, text):
        self.details_text.configure(state="normal")
        self.details_text.delete("1.0", "end")
        self.details_text.insert("1.0", text)
        self.details_text.configure(state="disabled")

    def _set_status(self, text, color=None):
        self.status_label.configure(
            text=f"● {text.upper()}",
            fg=color or COLORS["muted"],
        )

    def _update_control_states(self):
        if self.monitoring:
            self.start_button.configure(state="disabled")
            self.stop_button.configure(state="normal")
        else:
            self.start_button.configure(state="normal")
            self.stop_button.configure(state="disabled")

    # ------------------------------------------------------------------
    # Мониторинг в отдельном потоке
    # ------------------------------------------------------------------

    def start_monitoring(self, once=False):
        if self.closing:
            return

        if self.monitor_thread is not None and self.monitor_thread.is_alive():
            if self.stop_event.is_set():
                self.root.after(150, lambda: self.start_monitoring(once=once))
            return

        self.stop_event.clear()
        self.wake_event.clear()
        self.run_once = once
        self.monitoring = not once
        self._update_control_states()

        if once:
            self._set_status("Выполняется сканирование", COLORS["yellow"])
            self.footer_label.configure(text="Выполняется разовое измерение процессов...")
        else:
            self._set_status("Мониторинг активен", COLORS["green"])
            self.footer_label.configure(
                text=f"Мониторинг запущен. Интервал измерений: {MONITOR_INTERVAL:.0f} сек."
            )

        self.monitor_thread = threading.Thread(
            target=self._monitor_loop,
            name="ProcessMonitorWorker",
            daemon=True,
        )
        self.monitor_thread.start()

    def stop_monitoring(self):
        if self.monitor_thread is None or not self.monitor_thread.is_alive():
            self.monitoring = False
            self._update_control_states()
            self._set_status("Мониторинг остановлен", COLORS["muted"])
            return

        self.monitoring = False
        self.stop_event.set()
        self.wake_event.set()
        self._update_control_states()
        self._set_status("Остановка", COLORS["yellow"])
        self.footer_label.configure(text="Остановка мониторинга после текущего измерения...")

    def scan_now(self):
        if self.monitoring:
            self.wake_event.set()
            self.footer_label.configure(text="Запрошено немедленное обновление списка процессов.")
            return

        self.start_monitoring(once=True)

    def _monitor_loop(self):
        try:
            while not self.stop_event.is_set():
                cycle_started = time.monotonic()

                try:
                    processes = self.collector.collect_processes()
                    results = self.analyzer.analyze_all(processes)
                    self.storage.update_active_events(results)
                    events = self.storage.get_events(limit=50)

                    self.message_queue.put(
                        ("snapshot", processes, results, events, time.time())
                    )

                except Exception as error:
                    self.message_queue.put(("error", str(error)))

                if self.run_once:
                    break

                remaining = max(
                    0.0,
                    MONITOR_INTERVAL - (time.monotonic() - cycle_started),
                )

                if self.wake_event.wait(remaining):
                    self.wake_event.clear()

        finally:
            self.message_queue.put(("worker_stopped",))

    def _process_queue(self):
        if self.closing:
            return

        try:
            while True:
                message = self.message_queue.get_nowait()
                message_type = message[0]

                if message_type == "snapshot":
                    _, processes, results, events, collected_at = message
                    self._apply_snapshot(processes, results, events, collected_at)

                elif message_type == "error":
                    error_text = message[1]
                    self.footer_label.configure(
                        text=f"Ошибка при сборе или обработке данных: {error_text}"
                    )
                    self._set_status("Ошибка сбора данных", COLORS["red"])

                elif message_type == "worker_stopped":
                    self.monitor_thread = None
                    self.monitoring = False
                    self._update_control_states()
                    if not self.closing:
                        self._set_status("Мониторинг остановлен", COLORS["muted"])
                        self.footer_label.configure(text="Мониторинг остановлен.")

        except queue.Empty:
            pass

        self.root.after(120, self._process_queue)

    # ------------------------------------------------------------------
    # Обновление таблиц и сведений
    # ------------------------------------------------------------------

    def _apply_snapshot(self, processes, results, events, collected_at):
        self.latest_processes = {process.pid: process for process in processes}
        self.latest_results = {result.pid: result for result in results}

        suspicious_count = sum(1 for result in results if result.suspicious)
        self.total_var.set(str(len(processes)))
        self.suspicious_var.set(str(suspicious_count))
        self.scan_time_var.set(
            datetime.fromtimestamp(collected_at).strftime("%H:%M:%S")
        )

        # Положение прокрутки сохраняем, чтобы список не «прыгал» наверх.
        scroll_position = self.process_tree.yview()[0]

        for item in self.process_tree.get_children():
            self.process_tree.delete(item)

        ordered_processes = sorted(
            processes,
            key=lambda process: (
                -self.latest_results.get(process.pid).score
                if self.latest_results.get(process.pid) is not None
                else 0,
                process.pid,
            ),
        )

        for process in ordered_processes:
            result = self.latest_results.get(process.pid)

            cpu_text = (
                f"{process.cpu_percent:.1f}%"
                if process.cpu_percent is not None
                else "Нет данных"
            )
            memory_text = (
                f"{process.memory_percent:.2f}%"
                if process.memory_percent is not None
                else "Нет данных"
            )
            rules_text = (
                ", ".join(result.triggered_rules)
                if result and result.triggered_rules
                else "—"
            )
            score = result.score if result else 0

            tags = ()
            if result and result.suspicious:
                tags = ("suspicious",)
            elif result and result.triggered_rules:
                tags = ("detected",)

            self.process_tree.insert(
                "",
                "end",
                iid=str(process.pid),
                values=(
                    process.pid,
                    process.name,
                    cpu_text,
                    memory_text,
                    process.ppid if process.ppid is not None else "Нет данных",
                    process.parent_name or "Нет данных",
                    score,
                    rules_text,
                ),
                tags=tags,
            )

        self.process_tree.yview_moveto(scroll_position)

        if self.selected_pid is None:
            self._set_details(
                "Выберите процесс в таблице, чтобы посмотреть подробную информацию."
            )
        elif self.selected_pid in self.latest_processes:
            item_id = str(self.selected_pid)
            self.process_tree.selection_set(item_id)
            self.process_tree.focus(item_id)
            self._show_process_details(self.selected_pid)
        else:
            # Процесс завершился: оставляем последние показанные сведения,
            # чтобы их можно было дочитать.
            note = "Процесс завершился. Ниже сведения последнего измерения.\n\n"
            text = self.details_text.get("1.0", "end").strip()

            if not text.startswith("Процесс завершился"):
                self._set_details(note + text)

        self._update_alert_table(events)
        self.footer_label.configure(
            text=(
                f"Последнее измерение: "
                f"{datetime.fromtimestamp(collected_at).strftime('%d.%m.%Y %H:%M:%S')} "
                f"| Процессов: {len(processes)} "
                f"| Подозрительных: {suspicious_count}"
            )
        )

    def _update_alert_table(self, events):
        for item in self.alert_tree.get_children():
            self.alert_tree.delete(item)

        for event in events:
            detected_at = str(event.get("detected_at", ""))
            try:
                parsed = datetime.fromisoformat(detected_at)
                time_text = parsed.strftime("%H:%M:%S")
            except ValueError:
                time_text = detected_at

            self.alert_tree.insert(
                "",
                "end",
                values=(
                    time_text,
                    event.get("pid", ""),
                    event.get("process_name", ""),
                    event.get("score", ""),
                    event.get("rules", ""),
                ),
                tags=("warning",),
            )

    def _on_process_selected(self, _event=None):
        selection = self.process_tree.selection()

        # Пустой выбор появляется и при перестроении таблицы,
        # поэтому он не должен сбрасывать выбор пользователя.
        if not selection:
            return

        try:
            pid = int(selection[0])
        except ValueError:
            return

        self.selected_pid = pid
        self._show_process_details(pid)

    def _show_process_details(self, pid):
        process = self.latest_processes.get(pid)
        result = self.latest_results.get(pid)

        if process is None:
            return

        if process.memory_rss is None:
            memory_text = "Нет данных"
        else:
            memory_text = f"{process.memory_rss / (1024 * 1024):.2f} МБ"
            if process.memory_percent is not None:
                memory_text += f" ({process.memory_percent:.2f}%)"

        if process.network_available:
            network_text = (
                ", ".join(process.network_ips)
                if process.network_ips
                else "Нет удалённых TCP-адресов в полученных данных"
            )
        else:
            network_text = "Нет данных: сведения о TCP-соединениях недоступны"
            if not config.is_privileged():
                network_text += " (нужны права администратора/root)"

        created_text = config.format_time(
            process.create_time,
            "%d.%m.%Y %H:%M:%S",
        )

        if result is None:
            analysis_text = "Анализ не выполнен"
        else:
            rule_text = ", ".join(result.triggered_rules) or "нет"
            state_text = "ПОДОЗРИТЕЛЬНЫЙ" if result.suspicious else "не достигнут"
            analysis_text = (
                f"Оценка: {result.score} | Порог: 5 | "
                f"Предупреждение: {state_text}\n"
                f"Правила: {rule_text}"
            )
            if result.reasons:
                analysis_text += "\nПричины: " + " | ".join(result.reasons)

        cpu_text = (
            f"{process.cpu_percent:.1f}%"
            if process.cpu_percent is not None
            else "Нет данных"
        )
        details = (
            f"PID: {process.pid}    Имя: {process.name}\n"
            f"Путь: {process.exe or 'Нет данных'}\n"
            f"Родитель: {process.parent_name or 'Нет данных'} "
            f"(PPID: {process.ppid if process.ppid is not None else 'Нет данных'})\n"
            f"CPU: {cpu_text}\n"
        )
        details += (
            f"RAM: {memory_text}    Статус: {process.status or 'Нет данных'}\n"
            f"Время создания: {created_text}\n"
            f"TCP: {network_text}\n"
            f"{analysis_text}"
        )
        self._set_details(details)

    # ------------------------------------------------------------------
    # Экспорт журнала
    # ------------------------------------------------------------------

    def export_csv(self):
        output_path = filedialog.asksaveasfilename(
            title="Сохранить журнал предупреждений",
            defaultextension=".csv",
            initialdir=str(config.ensure_dir(config.get_exports_dir())),
            initialfile=f"process_monitor_{datetime.now():%Y%m%d_%H%M%S}.csv",
            filetypes=[("CSV-файл", "*.csv"), ("Все файлы", "*.*")],
        )

        if not output_path:
            return

        try:
            saved_path = self.storage.export_csv(output_path)
        except (OSError, sqlite3.Error) as error:
            messagebox.showerror(
                "Ошибка экспорта",
                f"Не удалось сохранить CSV-файл:\n{error}",
                parent=self.root,
            )
            return
        except Exception as error:
            messagebox.showerror(
                "Ошибка экспорта",
                f"Произошла ошибка:\n{error}",
                parent=self.root,
            )
            return

        messagebox.showinfo(
            "Экспорт завершён",
            f"Журнал сохранён:\n{saved_path}",
            parent=self.root,
        )

    def export_all_processes(self):
        """Сохраняет в CSV снимок всех процессов с результатами анализа."""
        if not self.latest_processes:
            messagebox.showinfo(
                "Нет данных",
                "Список процессов ещё не получен. "
                "Дождитесь первого измерения.",
                parent=self.root,
            )
            return

        processes = list(self.latest_processes.values())
        results = dict(self.latest_results)

        output_path = filedialog.asksaveasfilename(
            title="Сохранить список всех процессов",
            defaultextension=".csv",
            initialdir=str(config.ensure_dir(config.get_exports_dir())),
            initialfile=f"processes_{datetime.now():%Y%m%d_%H%M%S}.csv",
            filetypes=[("CSV-файл", "*.csv"), ("Все файлы", "*.*")],
        )

        if not output_path:
            return

        try:
            saved_path = self.storage.export_processes_csv(
                processes,
                results,
                output_path,
            )
        except Exception as error:
            messagebox.showerror(
                "Ошибка экспорта",
                f"Не удалось сохранить CSV-файл:\n{error}",
                parent=self.root,
            )
            return

        messagebox.showinfo(
            "Экспорт завершён",
            f"Сохранено процессов: {len(processes)}\n{saved_path}",
            parent=self.root,
        )

    # ------------------------------------------------------------------
    # Безопасная демонстрация правил на искусственных данных
    # ------------------------------------------------------------------

    @staticmethod
    def _demo_process(
        pid,
        name,
        exe,
        ppid=None,
        parent_name=None,
        cpu_percent=0.0,
        network_ips=(),
    ):
        return ProcessInfo(
            pid=pid,
            name=name,
            ppid=ppid,
            parent_name=parent_name,
            exe=exe,
            cpu_percent=cpu_percent,
            memory_percent=0.1,
            memory_rss=12 * 1024 * 1024,
            create_time=float(pid),
            status="running",
            network_ips=tuple(network_ips),
            network_available=True,
            collected_at=time.time(),
        )

    @staticmethod
    def _result_line(label, result):
        rules = ", ".join(result.triggered_rules) or "не сработало"
        return f"{label}: {rules}; оценка S = {result.score}"

    def run_rule_demo(self):
        """Проверяет R1–R5 на синтетических данных без запуска программ."""
        demo_analyzer = ProcessAnalyzer()
        profile = demo_analyzer.profile
        sample = profile.demo
        join = profile.pathmod.join
        temp_dir = profile.temp_dirs[0]

        # R1: файл условно расположен во временном каталоге.
        r1_process = self._demo_process(
            9101,
            sample.r1_name,
            join(temp_dir, sample.r1_file),
        )
        r1_result = demo_analyzer.analyze_process(r1_process)

        # R2: системоподобное имя, но путь не относится к системным каталогам.
        r2_process = self._demo_process(
            9102,
            sample.r2_name,
            sample.r2_exe,
        )
        r2_result = demo_analyzer.analyze_process(r2_process)

        # R3: условный запуск оболочки офисным приложением.
        r3_process = self._demo_process(
            9103,
            sample.r3_name,
            sample.r3_exe,
            ppid=9100,
            parent_name=sample.r3_parent,
        )
        r3_result = demo_analyzer.analyze_process(r3_process)

        # R4: три последовательных измерения с CPU >= 80%.
        r4_process = self._demo_process(
            9104,
            sample.r4_name,
            sample.r4_exe,
            cpu_percent=85.0,
        )
        r4_result = None
        for _ in range(3):
            r4_result = demo_analyzer.analyze_process(r4_process)

        # R5: условное внешнее TCP-соединение.
        r5_process = self._demo_process(
            9105,
            sample.r5_name,
            sample.r5_exe,
            network_ips=("203.0.113.10",),
        )
        r5_result = demo_analyzer.analyze_process(r5_process)

        # Проверка порога: R1 + R3 дают S = 5.
        combined_process = self._demo_process(
            9106,
            sample.combined_name,
            join(temp_dir, sample.combined_file),
            ppid=9100,
            parent_name=sample.r3_parent,
        )
        combined_result = demo_analyzer.analyze_process(combined_process)

        report = [
            "РЕЗУЛЬТАТЫ БЕЗОПАСНОЙ ПРОВЕРКИ ПРАВИЛ R1–R5",
            "",
            self._result_line("R1 — временный каталог", r1_result),
            self._result_line("R2 — системоподобное имя", r2_result),
            self._result_line("R3 — Office → интерпретатор", r3_result),
            self._result_line("R4 — высокая загрузка CPU", r4_result),
            self._result_line("R5 — внешний TCP-адрес", r5_result),
            "",
            self._result_line("Пороговый тест R1 + R3", combined_result),
            f"Предупреждение при S ≥ 5: {'ДА' if combined_result.suspicious else 'НЕТ'}",
            "",
            "Использованы только искусственные данные. Реальные процессы не запускались, "
            "а записи в журнал SQLite не добавлялись.",
        ]

        messagebox.showinfo(
            "Демонстрация правил",
            "\n".join(report),
            parent=self.root,
        )

    # ------------------------------------------------------------------
    # Завершение приложения
    # ------------------------------------------------------------------

    def close_application(self):
        self.closing = True
        self.stop_event.set()
        self.wake_event.set()
        self.root.destroy()


def main():
    root = tk.Tk()
    ProcessMonitorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
