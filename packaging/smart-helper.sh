#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "Informe um único dispositivo de bloco." >&2
    exit 1
fi

case "$1" in
    /dev/*) device_name=${1#/dev/} ;;
    *) exit 1 ;;
esac
case "$device_name" in
    ''|.*|*[!A-Za-z0-9_.-]*) exit 1 ;;
esac

if [ -L "$1" ] || [ ! -b "$1" ]; then
    echo "Dispositivo de bloco inválido." >&2
    exit 1
fi

for smartctl in /usr/sbin/smartctl /sbin/smartctl /usr/bin/smartctl; do
    if [ -x "$smartctl" ]; then
        exec "$smartctl" -j -H -A -i -- "$1"
    fi
done
echo "smartctl não encontrado. Instale o pacote smartmontools." >&2
exit 1
