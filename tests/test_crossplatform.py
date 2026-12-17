#!/usr/bin/env bash
# Имитация подозрительных процессов для показа ProcessMonitor (Linux).
#
#   bash demo_linux.sh start    запустить имитацию
#   bash demo_linux.sh status   показать, что запущено
#   bash demo_linux.sh stop     остановить и удалить созданные файлы
#
# Во /tmp создаются копии штатных программ (bash, sleep) под именами
# офисных приложений и системных служб. Вредоносного кода нет.
#
# Ожидаемая реакция ProcessMonitor (R4 сработает примерно через 10 секунд):
#   bash (родитель soffice.bin)    S = 5  R1 + R3        предупреждение
#   bash (родитель oosplash)       S = 5  R1 + R3        предупреждение
#   bash (родитель wps)            S = 5  R1 + R3        предупреждение
#   bash (родитель libreoffice)    S = 6  R1 + R3 + R4   предупреждение, нагрузка CPU
#   sshd, rsyslogd                 S = 4  R1 + R2        ниже порога, записей нет
#   soffice.bin, oosplash, wps,
#   libreoffice                    S = 2  R1             ниже порога
#
# Нагрузка на процессор создаётся только одним процессом (одно ядро).

set -u

DIR=/tmp
PIDFILE=/tmp/processmonitor_demo.pids
DURATION=900   # через сколько секунд всё завершится само
FILES=("$DIR/soffice.bin" "$DIR/libreoffice" "$DIR/oosplash" "$DIR/wps" \
       "$DIR/bash" "$DIR/rsyslogd" "$DIR/sshd")

BUSY="SECONDS=0; while [ \$SECONDS -lt $DURATION ]; do :; done"

launch() {
    # setsid даёт каждой группе процессов свой номер: так stop
    # завершает и родителя, и всех его потомков.
    setsid "$@" >/dev/null 2>&1 &
    echo $! >> "$PIDFILE"
}

start() {
    if [ -f "$PIDFILE" ]; then
        echo "Имитация уже запущена. Сначала выполните: bash $0 stop"
        exit 1
    fi

    for f in "${FILES[@]}"; do
        if [ -e "$f" ]; then
            echo "Файл $f уже существует, не перезаписываю."
            echo "Выполните: bash $0 stop"
            exit 1
        fi
    done

    BASH_BIN="$(command -v bash)"
    for name in soffice.bin libreoffice oosplash wps bash rsyslogd; do
        cp "$BASH_BIN" "$DIR/$name"
    done
    cp "$(command -v sleep)" "$DIR/sshd"

    : > "$PIDFILE"

    # Ниже порога: системное имя во временном каталоге (S = 4).
    launch "$DIR/sshd" "$DURATION"
    launch "$DIR/rsyslogd" -c "sleep $DURATION; true"

    # S = 5: «офисное» приложение запускает оболочку из /tmp.
    launch "$DIR/soffice.bin" -c "$DIR/bash -c 'sleep $DURATION; true'; true"
    launch "$DIR/oosplash" -c "$DIR/bash -c 'sleep $DURATION; true'; true"
    launch "$DIR/wps" -c "$DIR/bash -c 'sleep $DURATION; true'; true"

    # S = 6: то же, но оболочка ещё и нагружает процессор (одно ядро).
    launch "$DIR/libreoffice" -c "$DIR/bash -c '$BUSY'; true"

    echo "Имитация запущена (самозавершение через $DURATION с)."
    echo "Через 3-10 секунд в ProcessMonitor появятся 4 предупреждения."
    echo "Убрать: bash $0 stop"
}

status() {
    local found=0

    if [ -f "$PIDFILE" ]; then
        while read -r pid; do
            if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                echo "работает: PID $pid ($(ps -o args= -p "$pid" | cut -c1-60))"
                found=1
            fi
        done < "$PIDFILE"
    fi

    for f in "${FILES[@]}"; do
        [ -e "$f" ] && echo "файл есть: $f" && found=1
    done

    [ "$found" -eq 0 ] && echo "Имитация не запущена, файлов нет."
    return 0
}

stop() {
    if [ -f "$PIDFILE" ]; then
        while read -r pid; do
            [ -n "$pid" ] && kill -- "-$pid" 2>/dev/null
        done < "$PIDFILE"
        rm -f "$PIDFILE"
    fi

    # Запасной вариант: процессы, запущенные из наших файлов.
    pkill -f '^/tmp/(soffice\.bin|libreoffice|oosplash|wps|bash|rsyslogd|sshd)( |$)' 2>/dev/null

    sleep 0.5
    rm -f "${FILES[@]}"
    echo "Имитация остановлена, файлы удалены."
}

case "${1:-}" in
    start)  start ;;
    status) status ;;
    stop)   stop ;;
    *)      echo "Использование: bash $0 start | status | stop"; exit 1 ;;
esac
