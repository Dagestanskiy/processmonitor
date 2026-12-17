# ProcessMonitor — Windows и Linux

Учебная система эвристического мониторинга подозрительных процессов
по правилам R1–R5 (порог предупреждения S ≥ 5). Это не антивирус:
нет проверки сигнатур и содержимого файлов, нет карантина и лечения.
Программа ничего не завершает, не удаляет и не меняет в системе.

Требуется **Python 3.10 или новее**, `psutil`, Tkinter.

## Запуск в Windows (PowerShell)

```powershell
cd путь\к\ProcessMonitor
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Для полной картины можно запускать от имени администратора.

## Запуск в Linux (Debian, Ubuntu, Kali)

1. Установите пакеты (Tkinter в Debian-подобных системах — отдельный пакет):

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-tk
python3 --version        # должно быть 3.10 или новее
```

2. Создайте окружение и поставьте зависимости:

```bash
cd ~/ProcessMonitor
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

3. Запустите:

```bash
python app.py                      # обычный пользователь
sudo -E .venv/bin/python app.py    # с root — полная картина
```

Обычный пользователь видит путь к файлу и TCP-соединения только своих
процессов. Для остальных программа покажет «Нет данных» и не будет делать
вывод «соединений нет»: правило R5 для них просто не применяется, а R2
не срабатывает при неизвестном пути. Для полной картины нужен root.

Важно: запускайте `sudo` с интерпретатором из `.venv`
(`.venv/bin/python`), иначе будет использован системный Python без `psutil`.

### Если с sudo не открывается окно

* Ошибка «no display name» (X11, например Kali с Xfce):

```bash
sudo env DISPLAY=$DISPLAY XAUTHORITY=$XAUTHORITY .venv/bin/python app.py
```

* Сессия Wayland (по умолчанию в Ubuntu/GNOME) не пускает приложения root.
  Разрешите это на время запуска и потом отзовите:

```bash
xhost +SI:localuser:root
sudo -E .venv/bin/python app.py
xhost -SI:localuser:root
```

## Где хранятся данные

| ОС | Каталог |
|---|---|
| Windows | `%LOCALAPPDATA%\ProcessMonitor` |
| Linux | `~/.local/share/processmonitor` |

Внутри: `monitor.db` (журнал предупреждений) и `exports\` (CSV по умолчанию).
При запуске через `sudo` используется каталог пользователя, вызвавшего sudo,
а созданные файлы остаются за ним, поэтому журнал общий для обычного и
root-запуска. Каталог можно переопределить переменной окружения
`PROCESSMONITOR_HOME`.

Старый журнал Windows (`data\monitor.db` рядом с проектом) автоматически
не переносится. При необходимости скопируйте его вручную в
`%LOCALAPPDATA%\ProcessMonitor\monitor.db`.

## Кнопки экспорта

* **Экспорт CSV** — журнал предупреждений (только события с S ≥ 5).
  Смысл не менялся.
* **Экспорт всех процессов** — снимок всего списка процессов с оценкой
  и сработавшими правилами из последнего измерения.

## Проверки

```bash
python tests/run_all.py           # быстрые проверки
python tests/test_performance.py  # 30 измерений, ~40 секунд
python tests/test_gui_export.py   # пишет тестовое событие в реальный журнал
python tests/cleanup_test_event.py  # удаляет это тестовое событие
```

В Windows используйте тот же вызов из активированного `.venv`.
