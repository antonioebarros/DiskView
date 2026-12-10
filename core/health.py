"""Leitura de saúde de disco em dois níveis: udisksctl/sysfs (sem senha) e smartctl (via pkexec)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from core.models import DiskInfo, HealthAttribute, HealthReport

_VALID_DEV_RE = re.compile(r"/dev/[A-Za-z0-9_-][A-Za-z0-9_.-]*")
INSTALLED_SMART_HELPER = "/usr/libexec/diskview/smart-helper"


def _validate_dev_path(dev_path: str) -> bool:
    return bool(dev_path and _VALID_DEV_RE.fullmatch(dev_path))


def _find_smartctl() -> Optional[str]:
    for candidate in ("/usr/sbin/smartctl", "/sbin/smartctl", "/usr/bin/smartctl"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _parse_udisks_drive_path(block_info_text: str) -> Optional[str]:
    for line in block_info_text.splitlines():
        if "Drive:" in line:
            match = re.search(r"/org/freedesktop/UDisks2/(drives/[^\s']+)", line)
            if match:
                return match.group(1)
    return None


def _parse_udisks_drive_info(drive_text: str, disk: DiskInfo) -> HealthReport:
    """Interpreta a saída de `udisksctl info -p drives/...`."""
    model = disk.model
    serial = disk.serial
    firmware = ""
    temp_c: Optional[int] = None
    power_hours: Optional[int] = None
    bad_sectors: Optional[int] = None
    smart_enabled = False
    smart_failing: Optional[bool] = None
    smart_assessment = ""

    for raw_line in drive_text.splitlines():
        line = raw_line.strip()
        if line.startswith("Model:"):
            val = line.split(":", 1)[1].strip()
            if val:
                model = val
        elif line.startswith("Serial:"):
            serial = line.split(":", 1)[1].strip()
        elif line.startswith("Revision:"):
            firmware = line.split(":", 1)[1].strip()
        elif line.startswith("SmartEnabled:"):
            smart_enabled = line.split(":", 1)[1].strip().lower() == "true"
        elif line.startswith("SmartFailing:"):
            smart_failing = line.split(":", 1)[1].strip().lower() == "true"
        elif line.startswith("SmartSelftestStatus:") or line.startswith("SmartAssessment:"):
            smart_assessment = line.split(":", 1)[1].strip()
        elif line.startswith("SmartTemperature:"):
            # UDisks2 costuma reportar em Kelvin (ex: 306.15 ou 306 K) ou °C entre parênteses
            m_c = re.search(r"\((\d+(?:\.\d+)?)\s*°?C", line)
            if m_c:
                temp_c = int(round(float(m_c.group(1))))
            else:
                m_num = re.search(r"SmartTemperature:\s*(\d+(?:\.\d+)?)", line)
                if m_num:
                    val_f = float(m_num.group(1))
                    if val_f > 200:  # Kelvin
                        temp_c = int(round(val_f - 273.15))
                    elif val_f > 0:
                        temp_c = int(round(val_f))
        elif line.startswith("SmartPowerOnSeconds:"):
            m_sec = re.search(r"SmartPowerOnSeconds:\s*(\d+)", line)
            if m_sec:
                secs = int(m_sec.group(1))
                if secs > 0:
                    power_hours = secs // 3600
        elif line.startswith("SmartNumBadSectors:"):
            m_bad = re.search(r"SmartNumBadSectors:\s*(-?\d+)", line)
            if m_bad:
                val_i = int(m_bad.group(1))
                if val_i >= 0:
                    bad_sectors = val_i

    summary: List[str] = []
    if smart_enabled and (smart_failing is not None or temp_c is not None or power_hours is not None):
        if smart_failing:
            status = "CRITICO"
            summary.append("ALERTA: UDisks2 reportou falha SMART ativa neste disco.")
        elif bad_sectors and bad_sectors > 0:
            status = "ATENCAO"
            summary.append(f"Atenção: {bad_sectors} setor(es) defeituoso(s) detectado(s).")
        elif temp_c is not None and temp_c >= 60:
            status = "ATENCAO"
            summary.append(f"Atenção: temperatura elevada ({temp_c} °C).")
        else:
            status = "SAUDAVEL"
            summary.append("Status SMART reportado como saudável pelo serviço UDisks2.")

        if temp_c is not None:
            summary.append(f"Temperatura atual: {temp_c} °C")
        if power_hours is not None:
            summary.append(f"Tempo total ligado: {power_hours:,} horas".replace(",", "."))
        if bad_sectors is not None:
            summary.append(f"Setores defeituosos: {bad_sectors}")
        if smart_assessment:
            summary.append(f"Último autoteste/avaliação: {smart_assessment}")
        summary.append(
            "Para tabela completa de atributos SMART e desgaste do SSD, use [ Relatório SMART Completo ]."
        )
    else:
        status = "REQUER_AUTH"
        summary.append("Informações básicas lidas via UDisks2 (SMART detalhado não exposto sem senha).")
        summary.append("Clique em [ Relatório SMART Completo ] para consultar smartctl com autenticação nativa.")

    return HealthReport(
        device=disk.dev_path,
        source="udisksctl",
        overall_status=status,
        model=model,
        serial=serial,
        firmware=firmware,
        is_rotational=disk.is_rotational,
        temperature_c=temp_c,
        power_on_hours=power_hours,
        reallocated_sectors=bad_sectors,
        summary_lines=summary,
        raw_output=drive_text.strip(),
    )


def get_quick_health(disk: DiskInfo) -> HealthReport:
    """Consulta rápida e sem senha via udisksctl + sysfs."""
    if not _validate_dev_path(disk.dev_path):
        return HealthReport(
            device=disk.dev_path,
            source="sysfs",
            overall_status="DESCONHECIDO",
            error="Caminho de dispositivo inválido.",
        )

    udisks_bin = shutil.which("udisksctl")
    if udisks_bin:
        try:
            proc_b = subprocess.run(
                [udisks_bin, "info", "-b", disk.dev_path],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            if proc_b.returncode == 0 and proc_b.stdout:
                drive_rel = _parse_udisks_drive_path(proc_b.stdout)
                if drive_rel:
                    proc_d = subprocess.run(
                        [udisks_bin, "info", "-p", drive_rel],
                        capture_output=True,
                        text=True,
                        timeout=4,
                        check=False,
                    )
                    if proc_d.returncode == 0 and proc_d.stdout:
                        return _parse_udisks_drive_info(proc_d.stdout, disk)
        except Exception:
            pass

    # Fallback somente leitura via /sys/block
    summary = [
        f"Hardware detectado via kernel (/sys/block/{disk.kname}).",
        f"Modelo: {disk.model}  |  Tipo: {disk.media_type}  |  Interface: {disk.transport or 'N/D'}",
        "Leitura SMART automática indisponível sem privilégio administrativo.",
        "Clique em [ Relatório SMART Completo ] para consultar temperatura, horas e setores via smartctl.",
    ]
    return HealthReport(
        device=disk.dev_path,
        source="sysfs",
        overall_status="REQUER_AUTH",
        model=disk.model,
        serial=disk.serial,
        is_rotational=disk.is_rotational,
        summary_lines=summary,
        raw_output="\n".join(summary),
    )


def parse_smartctl_json(payload: Dict[str, Any], disk: DiskInfo, raw_text: str = "") -> HealthReport:
    """Interpreta saída JSON do `smartctl -j -H -A -i` (suporta SATA/ATA e NVMe)."""
    model = str(payload.get("model_name") or disk.model)
    serial = str(payload.get("serial_number") or disk.serial)
    firmware = str(payload.get("firmware_version") or "")

    smart_status = payload.get("smart_status") or {}
    passed = smart_status.get("passed")

    temp_c: Optional[int] = None
    temp_obj = payload.get("temperature")
    if isinstance(temp_obj, dict) and temp_obj.get("current") is not None:
        try:
            temp_c = int(temp_obj["current"])
        except (TypeError, ValueError):
            pass

    power_hours: Optional[int] = None
    pot_obj = payload.get("power_on_time")
    if isinstance(pot_obj, dict) and pot_obj.get("hours") is not None:
        try:
            power_hours = int(pot_obj["hours"])
        except (TypeError, ValueError):
            pass

    power_cycles: Optional[int] = None
    if payload.get("power_cycle_count") is not None:
        try:
            power_cycles = int(payload["power_cycle_count"])
        except (TypeError, ValueError):
            pass

    wear_pct: Optional[int] = None
    reallocated: Optional[int] = None
    pending: Optional[int] = None
    uncorrectable: Optional[int] = None
    attributes: List[HealthAttribute] = []

    # 1) Atributos SATA / ATA
    ata_table = (payload.get("ata_smart_attributes") or {}).get("table") or []
    for row in ata_table:
        attr_id = str(row.get("id", ""))
        name = str(row.get("name", ""))
        val = row.get("value")
        worst = row.get("worst")
        thresh = row.get("thresh")
        raw_obj = row.get("raw") or {}
        raw_val_int = raw_obj.get("value")
        raw_str = str(raw_obj.get("string") if raw_obj.get("string") is not None else raw_val_int)

        attr_status = "OK"
        when_failed = str(row.get("when_failed") or "").strip()
        if when_failed and when_failed != "-":
            attr_status = "FAIL"

        low_name = name.lower()
        if low_name == "reallocated_sector_ct":
            if isinstance(raw_val_int, int):
                reallocated = raw_val_int
                if raw_val_int > 0 and attr_status == "OK":
                    attr_status = "WARN"
        elif low_name == "reallocated_event_count":
            if isinstance(raw_val_int, int) and raw_val_int > 0 and attr_status == "OK":
                attr_status = "WARN"
        elif low_name == "current_pending_sector":
            if isinstance(raw_val_int, int):
                pending = raw_val_int
                if raw_val_int > 0 and attr_status == "OK":
                    attr_status = "WARN"
        elif low_name in ("offline_uncorrectable", "reported_uncorrect"):
            if isinstance(raw_val_int, int):
                uncorrectable = (uncorrectable or 0) + raw_val_int
                if raw_val_int > 0 and attr_status == "OK":
                    attr_status = "WARN"
        elif low_name in ("temperature_celsius", "airflow_temperature_cel") and temp_c is None:
            if isinstance(raw_val_int, int):
                # Alguns drives empacotam min/max nos bits altos; os 8 bits baixos são a temp atual
                cand = raw_val_int & 0xFF
                if 5 <= cand <= 110:
                    temp_c = cand
        elif low_name == "power_on_hours" and power_hours is None and isinstance(raw_val_int, int):
            power_hours = raw_val_int
        elif low_name in (
            "wear_leveling_count",
            "ssd_life_left",
            "media_wearout_indicator",
            "percent_lifetime_remain",
            "remaining_lifetime_perc",
        ):
            # Em muitos SSDs SATA (ex: Kingston SA400 / Crucial / Samsung), 'value' ou 'raw' representa vida restante (100 -> 0)
            if low_name == "ssd_life_left" and isinstance(raw_val_int, int) and 0 <= raw_val_int <= 100:
                wear_pct = 100 - raw_val_int
            elif isinstance(val, int) and 0 <= val <= 100:
                wear_pct = 100 - val

        attributes.append(
            HealthAttribute(
                attr_id=attr_id,
                name=name,
                value=str(val if val is not None else "—"),
                worst=str(worst if worst is not None else "—"),
                thresh=str(thresh if thresh is not None else "—"),
                raw_value=raw_str,
                status=attr_status,
            )
        )

    # 2) Atributos NVMe
    nvme_log = payload.get("nvme_smart_health_information_log")
    if isinstance(nvme_log, dict):
        if temp_c is None and isinstance(nvme_log.get("temperature"), int):
            temp_c = nvme_log["temperature"]
        if isinstance(nvme_log.get("percentage_used"), int):
            wear_pct = nvme_log["percentage_used"]
        if isinstance(nvme_log.get("media_errors"), int):
            uncorrectable = nvme_log["media_errors"]
        if power_hours is None and isinstance(nvme_log.get("power_on_hours"), int):
            power_hours = nvme_log["power_on_hours"]
        if power_cycles is None and isinstance(nvme_log.get("power_cycles"), int):
            power_cycles = nvme_log["power_cycles"]

        nvme_fields = [
            ("NVMe", "Critical Warning", nvme_log.get("critical_warning")),
            ("NVMe", "Temperature (°C)", nvme_log.get("temperature")),
            ("NVMe", "Available Spare (%)", nvme_log.get("available_spare")),
            ("NVMe", "Percentage Used (%)", nvme_log.get("percentage_used")),
            ("NVMe", "Power Cycles", nvme_log.get("power_cycles")),
            ("NVMe", "Power On Hours", nvme_log.get("power_on_hours")),
            ("NVMe", "Unsafe Shutdowns", nvme_log.get("unsafe_shutdowns")),
            ("NVMe", "Media Errors", nvme_log.get("media_errors")),
        ]
        for aid, aname, aval in nvme_fields:
            if aval is not None:
                st = "OK"
                if aname == "Critical Warning" and aval != 0:
                    st = "FAIL"
                elif aname == "Media Errors" and aval > 0:
                    st = "WARN"
                elif aname == "Percentage Used (%)" and aval >= 85:
                    st = "WARN"
                attributes.append(
                    HealthAttribute(
                        attr_id=aid,
                        name=aname,
                        value=str(aval),
                        worst="—",
                        thresh="—",
                        raw_value=str(aval),
                        status=st,
                    )
                )

    # Classificação geral
    summary: List[str] = []
    if passed is False:
        overall = "CRITICO"
        summary.append("CRÍTICO: O disco REPROVOU no teste geral de saúde SMART (FAILED). Faça backup imediatamente.")
    elif (
        (reallocated is not None and reallocated > 0)
        or (pending is not None and pending > 0)
        or (uncorrectable is not None and uncorrectable > 0)
        or (wear_pct is not None and wear_pct >= 85)
        or (temp_c is not None and temp_c >= 60)
    ):
        overall = "ATENCAO"
        summary.append("ATENÇÃO: O teste geral SMART passou, mas há indicadores que merecem acompanhamento.")
    elif passed is True:
        overall = "SAUDAVEL"
        summary.append("SAUDÁVEL: O disco passou no teste geral de saúde SMART (PASSED) sem alertas críticos.")
    else:
        overall = "DESCONHECIDO"
        summary.append("Não foi possível determinar o status SMART geral (dispositivo pode não suportar SMART).")

    if temp_c is not None:
        temp_note = " (normal)" if temp_c < 50 else (" (quente)" if temp_c < 60 else " (muito alta!)")
        summary.append(f"Temperatura: {temp_c} °C{temp_note}")
    if power_hours is not None:
        days = power_hours / 24.0
        summary.append(f"Horas ligado: {power_hours:,} h (~{days:.0f} dias)".replace(",", "."))
    if power_cycles is not None:
        summary.append(f"Ciclos de energia: {power_cycles:,}".replace(",", "."))
    if wear_pct is not None:
        remaining = max(0, 100 - wear_pct)
        summary.append(f"Vida útil estimada do SSD: {remaining}% restante ({wear_pct}% usado)")
    if reallocated is not None:
        summary.append(f"Setores realocados: {reallocated}")
    if pending is not None:
        summary.append(f"Setores pendentes: {pending}")
    if uncorrectable is not None:
        summary.append(f"Erros incorrigíveis: {uncorrectable}")

    return HealthReport(
        device=disk.dev_path,
        source="smartctl",
        overall_status=overall,
        model=model,
        serial=serial,
        firmware=firmware,
        is_rotational=disk.is_rotational,
        temperature_c=temp_c,
        power_on_hours=power_hours,
        power_cycles=power_cycles,
        wear_pct=wear_pct,
        reallocated_sectors=reallocated,
        pending_sectors=pending,
        uncorrectable_sectors=uncorrectable,
        summary_lines=summary,
        attributes=attributes,
        raw_output=raw_text or json.dumps(payload, indent=2, ensure_ascii=False),
    )


def get_full_smart_health(disk: DiskInfo) -> Tuple[HealthReport, str]:
    """Consulta o relatório SMART pelo helper de leitura instalado.

    Retorna (HealthReport, log_line).
    """
    if not _validate_dev_path(disk.dev_path):
        rep = HealthReport(
            device=disk.dev_path,
            source="smartctl",
            overall_status="DESCONHECIDO",
            error="Dispositivo inválido.",
        )
        return rep, f"smartctl -> dispositivo inválido: {disk.dev_path}"

    smartctl_bin = _find_smartctl()
    if not smartctl_bin:
        rep = HealthReport(
            device=disk.dev_path,
            source="smartctl",
            overall_status="DESCONHECIDO",
            error="Utilitário 'smartctl' (pacote smartmontools) não encontrado.",
            summary_lines=["Instale 'smartmontools' para habilitar relatórios SMART completos."],
        )
        return rep, "smartctl -> utilitário não encontrado"

    pkexec_bin = shutil.which("pkexec")
    if not os.access(INSTALLED_SMART_HELPER, os.X_OK):
        rep = HealthReport(
            device=disk.dev_path,
            source="smartctl",
            overall_status="REQUER_AUTH",
            error="Helper SMART não instalado. Execute o instalador do DiskView atualizado.",
        )
        return rep, "smartctl -> helper indisponível"
    if pkexec_bin:
        cmd = [pkexec_bin, INSTALLED_SMART_HELPER, disk.dev_path]
    else:
        rep = HealthReport(
            device=disk.dev_path,
            source="smartctl",
            overall_status="REQUER_AUTH",
            error="pkexec não encontrado para solicitar autenticação administrativa.",
        )
        return rep, "smartctl -> pkexec indisponível"

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
    except subprocess.TimeoutExpired:
        rep = HealthReport(
            device=disk.dev_path,
            source="smartctl",
            overall_status="DESCONHECIDO",
            error="Tempo esgotado aguardando smartctl/autenticação.",
        )
        return rep, f"smartctl {disk.dev_path} -> timeout"
    except Exception as exc:
        rep = HealthReport(
            device=disk.dev_path,
            source="smartctl",
            overall_status="DESCONHECIDO",
            error=str(exc),
        )
        return rep, f"smartctl {disk.dev_path} -> erro: {exc}"

    # pkexec retorna 126 quando o usuário cancela a senha ou 127 se não autorizado
    if proc.returncode == 126 and not proc.stdout.strip():
        rep = HealthReport(
            device=disk.dev_path,
            source="smartctl",
            overall_status="REQUER_AUTH",
            summary_lines=["Autenticação cancelada pelo usuário. Nenhuma alteração foi feita."],
            error="Autenticação cancelada.",
        )
        return rep, f"pkexec smartctl {disk.dev_path} -> cancelado pelo usuário"

    if proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            report = parse_smartctl_json(payload, disk, raw_text=proc.stdout)
            return report, f"smartctl {disk.dev_path} -> status={report.overall_status}"
        except json.JSONDecodeError:
            pass

    err_msg = proc.stderr.strip() or proc.stdout.strip() or f"código de saída {proc.returncode}"
    rep = HealthReport(
        device=disk.dev_path,
        source="smartctl",
        overall_status="DESCONHECIDO",
        error=err_msg,
        summary_lines=[f"Não foi possível ler dados SMART: {err_msg}"],
        raw_output=err_msg,
    )
    return rep, f"smartctl {disk.dev_path} -> erro ({proc.returncode})"
