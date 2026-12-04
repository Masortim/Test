"""Генерация лончера портативного приложения.

Лончер — это то, что пользователь запускает из портативной папки. Его задачи:

1. Определить собственное расположение независимо от буквы диска и текущего
   каталога (флешка на разных ПК получает разные буквы).
2. Перенаправить пользовательские каталоги (APPDATA, LOCALAPPDATA, TEMP,
   USERPROFILE, Documents и т.д.) внутрь портативной папки.
3. Дополнить PATH локальными зависимостями.
4. Аккуратно поработать с реестром: сохранить прежнее состояние чужого ПК,
   подставить настройки программы, а после выхода выгрузить их обратно в
   портатив и вернуть реестр в исходное состояние.
5. Запустить программу (или её лаунчер/конфигуратор), дождаться завершения
   и вернуть её код возврата.

Почему ``Launch.bat`` строго ASCII
----------------------------------
cmd.exe читает .bat не построчно, а блоками, запоминая **байтовое** смещение.
Если внутри файла сменить кодовую страницу (``chcp``) или положить
многобайтовый символ, смещение «съезжает»: интерпретатор начинает читать
команды с середины строки и аварийно завершает работу. Внешне это выглядит
как «окно мигнуло и закрылось», без единого сообщения.

Поэтому генератор:

* не вставляет ``chcp`` вообще;
* проверяет результат на чистый ASCII (``ensure_ascii_bat``) и падает с
  ошибкой, если что-то не-ASCII просочилось в шаблон;
* не-ASCII имена файлов подставляет не литералом, а маской ``?`` — cmd
  раскрывает её через файловую систему и получает корректное имя в Unicode.

Мы генерируем несколько вариантов запуска:
  * ``App/LaunchPortable.exe`` — основной запуск двойным кликом; готовый
    бинарник собирается отдельно и копируется оркестратором;
  * ``Launch.bat`` — запасной вариант, работает на любой Windows;
  * ``LaunchHidden.vbs`` — тот же запасной запуск, но без окна консоли;
  * ``Launch_Launcher.bat`` / ``Launch_Configurator.bat`` — два полезных
    коротких вызова официального лаунчера и окна настроек;
  * ``Launch_Menu.bat`` — единое меню всех целей, включая редкие утилиты;
  * ``launcher.py`` — та же логика на Python (для сборки launcher.exe).
"""
from __future__ import annotations

import json
import os
import re
import string
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .. import __version__
from .redist import REDIST_DIR_NAME, SILENT_SCRIPT_NAME as REDIST_SCRIPT_NAME
from .netstack import (CREATED_DEVICES_FILE, NETSTACK_DIR_NAME,
                       SETUP_SCRIPT_NAME,
                      TEARDOWN_SCRIPT_NAME, STATE_DIR_NAME,
                      CREATED_SERVICES_FILE, DRIVER_PACKAGES_FILE)

#: Маркер портативной папки внутри захваченного .reg (см. core/registry.py).
ROOT_TOKEN = "@@PORTABLE_ROOT@@"

#: Максимум ключей реестра, обслуживаемых лончером (защита от «простыни»).
MAX_REGISTRY_KEYS = 256

#: Имя готового EXE-лончера в ``App``. Из ``Launch.bat`` он вызывается для
#: починки путей после переноса папки (``--repair-paths``).
EXE_LAUNCHER_NAME = "LaunchPortable.exe"

#: Максимум строк в предстартовой проверке системных библиотек.
MAX_RUNTIME_CHECKS = 12


@dataclass
class TargetInfo:
    """Информация об исполняемом файле в составе портативного приложения."""
    name: str
    rel_path: str
    role: str = "main"        # "main", "launcher", "config", "tool", "auxiliary"
    description: str = ""
    bat_name: str = ""
    vbs_name: str = ""


@dataclass
class LauncherConfig:
    app_name: str
    # Относительный (внутри портативной папки) путь к главному exe программы.
    target_exe_rel: str
    # Аргументы, передаваемые целевой программе.
    target_args: List[str] = field(default_factory=list)
    # Имя папки для «песочницы» пользовательских данных внутри портатива.
    data_dir_name: str = "PortableData"
    # Применять ли захваченный реестр.
    apply_registry: bool = True
    reg_file_name: str = "portable.reg"
    # Отдельный файл для HKLM: без прав администратора он не импортируется,
    # и его ошибка не должна мешать импорту пользовательских настроек.
    machine_reg_file_name: str = "portable_machine.reg"
    # Ключи, которые лончер сохраняет обратно в портатив после выхода.
    registry_keys: List[str] = field(default_factory=list)
    # Ключи, созданные установщиком: их после выхода нужно удалить из системы.
    registry_created_keys: List[str] = field(default_factory=list)
    # Нужна ли подстановка пути портатива в .reg при запуске.
    registry_has_root_token: bool = False
    # Дополнительные переменные окружения (имя -> значение; поддерживает %VAR%).
    extra_env: Dict[str, str] = field(default_factory=dict)
    # Относительные папки, добавляемые в PATH.
    path_prepend: List[str] = field(default_factory=list)
    # Временно перенаправлять Windows Known Folder «Документы». Одного
    # USERPROFILE недостаточно: .NET/WinAPI-конфигураторы читают путь через
    # SHGetKnownFolderPath и иначе пишут настройки в реальный профиль.
    redirect_known_folders: bool = False
    # Все обнаруженные цели (главный exe, лаунчер, конфигуратор, утилиты)
    targets: List[TargetInfo] = field(default_factory=list)
    launcher_target_rel: str = ""
    config_target_rel: str = ""
    # Имя отдельного EXE-лончера в корне портатива -> запускаемая цель.
    # Все эти файлы являются копиями одного PortableLauncher.exe, поэтому
    # выбор цели хранится в переносимом JSON, а не в абсолютном пути.
    launcher_aliases: Dict[str, str] = field(default_factory=dict)
    # Распространяемые компоненты (VC++, DirectX…), которые не удалось
    # принести в портатив. Лончер проверяет их перед стартом и объясняет,
    # чего не хватает, вместо системного окна «отсутствует MSVCR110.dll».
    # Каждая запись: {"dll", "title", "url", "arch"}.
    runtime_requirements: List[Dict[str, str]] = field(default_factory=list)
    # Установщики пакетов, положенные в папку Redist. Лончер только сообщает
    # о недостающей библиотеке; пакет запускается пользователем вручную,
    # чтобы системная установка не происходила без отдельного действия.
    # Каждая запись: {"file", "title", "kind", "args", "dlls", "arch"}.
    runtime_installers: List[Dict[str, str]] = field(default_factory=list)
    # --- завершение сеанса ---------------------------------------------------
    # Сколько секунд лончер ждёт запуска настоящей программы, если сначала
    # стартовал официальный launcher/splash.
    shutdown_spawn_grace: float = 6.0
    # Сколько секунд процессу ИЗ ПОРТАТИВА без единого видимого окна
    # позволено удерживать сеанс. Ровно из-за этого пункта раньше нельзя было
    # удалить папку: программа закрыта, а её апдейтер/крэш-хендлер продолжал
    # работать в фоне, и лончер (лежащий в App) ждал его сутки.
    shutdown_idle_grace: float = 20.0
    # Пауза между вежливым WM_CLOSE и принудительным завершением.
    shutdown_close_grace: float = 5.0
    # Потолок одного сеанса, секунды.
    shutdown_max_wait: float = 86400.0
    # Добивать то, что не закрылось само. Выключать стоит только при отладке:
    # без этого папка снова может остаться заблокированной.
    shutdown_kill_leftovers: bool = True
    # Разбирать ли открытые файлы папки (таблица дескрипторов ядра). Это
    # единственный способ отпустить файл, который держит системная служба
    # (кэш шрифтов и `PortableData\Temp\is-XXXX.tmp` — типичный случай).
    shutdown_deep_check: bool = True
    # Сколько секунд отводится на обход дескрипторов: лучше неполный
    # разбор, чем лончер, который не выходит.
    shutdown_handle_budget: float = 8.0
    # Убирать ли запись «Установленные программы», созданную установщиком
    # внутри портатива (см. core/registry.safe_uninstall_entries). Портатив не
    # устанавливается, поэтому по умолчанию да.
    hide_installed_entry: bool = True
    # Убирать ли и «осиротевшие» записи с тем же именем, чьи пути на этом ПК
    # отсутствуют. Так выглядит след установки, сделанной внутри портатива:
    # файлы легли в App, а запись помнит каталог, которого здесь никогда не
    # было. Настоящая установка той же программы оставляет существующие файлы
    # и не трогается.
    remove_orphan_entries: bool = True
    # Записи списка приложений, которые этот установщик создал при сборке
    # (сравнение снимков реестра до и после). Лончер удаляет именно их, даже
    # если значения уже переписаны апдейтером программы.
    host_cleanup_records: List[Dict[str, str]] = field(default_factory=list)
    # Потолок времени на предстартовые шаги лончера, секунды. Всё, что не
    # успело до старта программы, доделывается в фоне: пользователь ждёт
    # окно, а не отчёт. 0 — без потолка (все шаги до старта, как раньше).
    prelaunch_budget_seconds: float = 2.5
    # Чистить ли PortableData\Temp между запусками: распакованное туда
    # установщиками и держит потом папку.
    shutdown_purge_temp: bool = True
    # --- сквозные сохранения -------------------------------------------------
    # Описание общего хранилища сейвов (см. core/saves.py). Прямой запуск
    # App\Game.exe получает настоящий профиль Windows, а лончер —
    # перенаправленный: без этой секции каждый способ запуска видел бы свои
    # собственные сохранения. Структура: {"enabled", "mode", "store",
    # "entries": [...], "discovery": {...}}.
    shared_saves: Dict[str, object] = field(default_factory=dict)
    # --- обновление программы внутри портатива -------------------------------
    # Блок ``update`` из launcher_config.json: адрес актуального установщика,
    # следы родного апдейтера, ключи тихой установки (см. UPDATE_PROFILES).
    # Пустой словарь - значит «взять профиль программы, если он есть».
    update: Dict[str, object] = field(default_factory=dict)
    # --- служебные порты программы -------------------------------------------
    # Блок ``service_ports`` из launcher_config.json: порты, которые фоновые
    # сервисы программы привязывают жёстко (см. SERVICE_PORT_PROFILES).
    # Лончер перед стартом освобождает занятый порт (свой остаток прошлого
    # запуска) или переносит программу на свободный порт через её же конфиг.
    # Пустой словарь - значит «взять профиль программы, если он есть».
    service_ports: Dict[str, object] = field(default_factory=dict)
    # --- вход в аккаунт через браузер по умолчанию ---------------------------
    # Блок ``browser_login`` из launcher_config.json: лончер не даёт
    # перенаправленному профилю портатива создать второй профиль браузера.
    # Пустой словарь означает «включено по умолчанию», поэтому обновлённый
    # лончер лечит и портативы, собранные прежними версиями.
    browser_login: Dict[str, object] = field(default_factory=dict)
    # Сетевые компоненты (драйвер TAP-Windows и службы), перенесённые в
    # папку NetStack/ портатива: {"manifest", "setup", "teardown",
    # "driver_services", "service_names", "stop_on_exit"}. Пусто — компонентов
    # нет; лончер тогда даже не дёргает NetStack-скрипты.
    netstack: Dict[str, object] = field(default_factory=dict)
    # Код выбранного языка установки («ru», «en», ...), если задан.
    language: str = ""
    # --- относительные пути (см. core/relpaths.py) ---------------------------
    # Секция ``relative_paths`` конфига: следует ли лончеру при запуске
    # сравнивать запомненный корень портатива с текущим и переписывать
    # абсолютные пути старого корня новым (перенос между дисками). Пустой
    # словарь — секция не пишется, лончер берёт значения по умолчанию.
    relative_paths: Dict[str, object] = field(default_factory=dict)


# --- утилиты экранирования ----------------------------------------------------

_ASCII_OK = set(string.printable) - {"\x0b", "\x0c"}


def is_ascii_safe(text: str) -> bool:
    """True, если строку можно без риска положить в .bat литералом."""
    return all(ch in _ASCII_OK for ch in text)


def ensure_ascii_bat(text: str) -> str:
    """Страховка: .bat обязан быть чистым ASCII (см. модуль docstring)."""
    bad = {ch for ch in text if ch not in _ASCII_OK}
    if bad:
        shown = ", ".join(f"U+{ord(ch):04X}" for ch in sorted(bad))
        raise ValueError(
            "Launch.bat должен содержать только ASCII, иначе cmd.exe теряет "
            f"смещение чтения и окно закрывается. Найдены символы: {shown}"
        )
    return text


def ascii_display(text: str, fallback: str = "the application") -> str:
    """Готовит человекочитаемую ASCII-подпись для echo/title."""
    cleaned = "".join(ch if ch in _ASCII_OK else " " for ch in text)
    cleaned = " ".join(cleaned.split())
    # Символы, ломающие echo, из подписи просто убираем.
    for ch in '&|<>^"%()':
        cleaned = cleaned.replace(ch, "")
    cleaned = cleaned.strip()
    return cleaned if len(cleaned) >= 2 else fallback


def _bat_set_value(value: str) -> str:
    """Значение для ``set "K=V"``.

    Внутри кавычек cmd не трактует ``& | < > ( )`` как операторы, поэтому
    экранировать их нельзя — иначе ``^`` попадёт прямо в значение и путь
    вида ``D:\\A&B`` превратится в ``D:\\A^&B``. Реально требуется только
    удвоение ``%``; кавычки в путях Windows запрещены и просто убираются.
    """
    return value.replace('"', "").replace("%", "%%")


def _bat_echo(text: str) -> str:
    """Текст для ``echo``: здесь операторы уже вне кавычек и их надо гасить."""
    out = text.replace("^", "^^")
    for ch in ("&", "|", "<", ">", "(", ")"):
        out = out.replace(ch, "^" + ch)
    out = out.replace("%", "%%")
    return out.replace("\r", " ").replace("\n", " ")


def _bat_quote_arg(arg: str) -> str:
    if arg and not any(c in arg for c in ' \t"'):
        return arg.replace("%", "%%")
    return '"' + arg.replace('"', '\\"').replace("%", "%%") + '"'


def _bat_args(args: Sequence[str]) -> str:
    return " ".join(_bat_quote_arg(a) for a in args)


def _win_rel(path: str) -> str:
    return path.replace("/", "\\").strip("\\")


def _wildcard_mask(name: str) -> str:
    """Заменяет не-ASCII символы маской ``?`` для поиска через файловую систему."""
    return "".join(ch if ch in _ASCII_OK else "?" for ch in name)


# --- блоки .BAT ---------------------------------------------------------------

def _path_lines(cfg: LauncherConfig) -> str:
    lines: List[str] = []
    for rel in cfg.path_prepend:
        rel = _win_rel(rel)
        if not is_ascii_safe(rel):
            # Не-ASCII каталог в PATH литералом писать нельзя; он и так будет
            # доступен как рабочая папка программы.
            continue
        lines.append(f'set "PATH=%PORTABLE_ROOT%\\{_bat_set_value(rel)};%PATH%"')
    if not lines:
        lines.append("rem (no local dependency folders were detected)")
    return "\n".join(lines)


def _ascii_token(value: str) -> str:
    """Готовит имя файла/ссылку к подстановке в .bat литералом.

    Символы, которые cmd.exe считает операторами, просто удаляются: имя DLL
    и адрес пакета их не содержат, а случайный мусор не должен ломать разбор.
    """
    cleaned = "".join(ch for ch in str(value) if ch in _ASCII_OK)
    for ch in '"%&|<>^()\r\n\t':
        cleaned = cleaned.replace(ch, "")
    return cleaned.strip()


def _runtime_check_block(cfg: LauncherConfig) -> str:
    """Проверяет зависимости и только показывает инструкции по установке.

    Runtime-пакеты могут менять общесистемные компоненты и требуют UAC.
    Поэтому лончер никогда не запускает их автоматически: пользователь сам
    решает, доверяет ли пакету и хочет ли запускать Install-Redist.cmd.
    """
    calls: List[str] = []
    has_sxs = False
    for item in cfg.runtime_requirements[:MAX_RUNTIME_CHECKS]:
        dll = _ascii_token(item.get("dll", ""))
        if not dll:
            continue
        # api-ms-win-crt-* is an API Set contract, not a file. Looking for it
        # in System32 always fails on Windows 10/11; ucrtbase.dll is payload.
        if dll.lower().startswith("api-ms-win-crt-"):
            continue
        title = ascii_display(item.get("title", ""),
                              fallback="Microsoft runtime package")
        url = _ascii_token(item.get("url", ""))
        manifest = _ascii_token(item.get("manifest", ""))
        family = _ascii_token(item.get("sxs_family", ""))
        if not (manifest and family):
            manifest = ""
            family = ""
        else:
            has_sxs = True
        calls.append(
            f'call :portable_need_dll "{dll}" "{title}" "{url}" '
            f'"{manifest}" "{family}"')
    if not calls:
        return ("rem (this program needs no extra Microsoft runtime "
                "components)\ngoto :eof")

    lines = ['set "PORTABLE_RUNTIME_MISSING="'] + calls
    lines += [
        "if not defined PORTABLE_RUNTIME_MISSING goto :eof",
        "echo   No packages were installed automatically.",
    ]
    if cfg.runtime_installers:
        lines += [
            "echo   If you trust these packages and want to install them,",
            f"echo   run {REDIST_DIR_NAME}\\{REDIST_SCRIPT_NAME} manually.",
            "echo   It may request administrator permission and change Windows.",
        ]
    else:
        lines += [
            "echo   Review redistributables.txt and use its official download links.",
            "echo   Installing a package may request administrator permission",
            "echo   and change Windows.",
        ]
    if has_sxs:
        lines += [
            "echo   Missing Visual C++ 2005/2008 side-by-side assemblies can",
            "echo   cause Windows error 14001. Install the package manually",
            "echo   only if you have decided to allow that system change.",
        ]
    lines += [
        "echo   The program will still be attempted; some components are optional.",
        "echo.",
        "goto :eof",
    ]
    return "\n".join(lines)

def _netstack_impls(cfg: LauncherConfig) -> Tuple[str, str]:
    """Тексты подпрограмм :bat-label:`:portable_netstack_setup/_teardown`.

    Идемпотентность держит сам ``NetStack\\Setup.cmd`` (реестр/``sc query``);
    здесь лишь дешёвый пред-запуск ``--check`` без повышения: на компьютере,
    где драйвер уже стоит, лончер вообще не покажет UAC.
    """
    if not cfg.netstack:
        return (
            "rem (this program carries no network drivers or services)\n"
            "goto :eof",
            "rem (no companion services to unregister)\n"
            "goto :eof",
        )
    data_dir = _bat_set_value(cfg.data_dir_name)
    if not is_ascii_safe(data_dir):
        data_dir = "PortableData"
    setup = (f'set "NETSTACK_SCRIPT=%PORTABLE_ROOT%\\{NETSTACK_DIR_NAME}'
             f'\\{SETUP_SCRIPT_NAME}"')
    teardown_state = (f'%PORTABLE_ROOT%\\{data_dir}\\{STATE_DIR_NAME}'
                      f'\\{CREATED_SERVICES_FILE}')
    setup_impl = "\n".join([
        setup,
        'if not exist "%NETSTACK_SCRIPT%" goto :eof',
        'call "%NETSTACK_SCRIPT%" --check >nul 2>&1',
        "rem 0 means every component is present; 2/3/4 mean driver/service",
        "rem missing on this PC and Setup.cmd has to fix it once.",
        "if not errorlevel 2 goto netstack_setup_done",
        "echo   Network components (driver/service) are missing on this PC.",
        "echo   Installing them now - one UAC prompt, then the program starts.",
        'call "%NETSTACK_SCRIPT%"',
        ":netstack_setup_done",
        "goto :eof",
    ])
    teardown_impl = "\n".join([
        f'set "NETSTACK_SCRIPT=%PORTABLE_ROOT%\\{NETSTACK_DIR_NAME}'
        f'\\{TEARDOWN_SCRIPT_NAME}"',
        'if not exist "%NETSTACK_SCRIPT%" goto :eof',
        "rem Teardown is owed something only while this PC still has OUR",
        "rem leftovers: services we registered, or (isolation mode) driver",
        "rem packages we published. The script re-reads both markers itself.",
        f'set "NETSTACK_STATE=%PORTABLE_ROOT%\\{data_dir}\\{STATE_DIR_NAME}"',
        'set "NETSTACK_TD=0"',
        f'if exist "{teardown_state}" set "NETSTACK_TD=1"',
        f'if exist "%NETSTACK_STATE%\\{DRIVER_PACKAGES_FILE}" '
        'set "NETSTACK_TD=1"',
        # Адаптер мог быть создан на ПК, где пакет драйвера уже стоял: тогда
        # driver-packages.txt пуст, но своё устройство снять всё равно надо.
        f'if exist "%NETSTACK_STATE%\\{CREATED_DEVICES_FILE}" '
        'set "NETSTACK_TD=1"',
        'if "%NETSTACK_TD%" == "0" goto :eof',
        "echo   Removing the services and drivers this portable created"
        " on this PC...",
        'call "%NETSTACK_SCRIPT%"',
        "goto :eof",
    ])
    return setup_impl, teardown_impl


#: Ссылка на переменную в значении (``%PORTABLE_ROOT%``, ``%APPDATA%``…).
_ENV_VAR_REF = re.compile(r"%[A-Za-z_][A-Za-z0-9_]*%")


def _bat_env_value(value: str) -> str:
    """Значение ``set "K=V"``: ``%VAR%`` раскрывается, одиночный ``%`` — нет.

    ``_bat_set_value`` удваивает все проценты, потому что для путей это
    правильно. Для значений ``extra_env`` это неверно: там ``%VAR%`` — ссылка,
    которую обязан раскрыть cmd при выполнении. Раньше ``%PORTABLE_ROOT%``
    превращался в ``%%PORTABLE_ROOT%%``, и программа получала буквальный
    текст: так ломались ``WEBVIEW2_USER_DATA_FOLDER`` и ``VSCODE_APPDATA`` у
    Cursor. Ссылки оставляем как есть, случайный одиночный ``%`` удваиваем.
    """
    parts: List[str] = []
    last = 0
    for match in _ENV_VAR_REF.finditer(value):
        parts.append(value[last:match.start()].replace("%", "%%"))
        parts.append(match.group(0))
        last = match.end()
    parts.append(value[last:].replace("%", "%%"))
    return "".join(parts).replace('"', "")


def _env_lines(cfg: LauncherConfig) -> str:
    """``set "K=V"`` для extra_env; ``%VAR%`` раскрывает cmd (см. выше)."""
    lines: List[str] = []
    for key, value in cfg.extra_env.items():
        if not key or any(ch in key for ch in "= \t\r\n%&|<>^()\"") \
                or not is_ascii_safe(key) or not is_ascii_safe(str(value)):
            continue
        lines.append(f'set "{key}={_bat_env_value(str(value))}"')
    if not lines:
        lines.append("rem (no custom environment variables)")
    return "\n".join(lines)


def _target_lines(cfg: LauncherConfig) -> str:
    rel = _win_rel(cfg.target_exe_rel)
    if is_ascii_safe(rel):
        base_lines = [f'set "PORTABLE_TARGET=%PORTABLE_ROOT%\\{_bat_set_value(rel)}"']
    else:
        # Не-ASCII путь: литерал сломал бы разбор .bat, поэтому имя ищется маской.
        mask = _bat_set_value(_wildcard_mask(rel))
        directory, _, filename = rel.rpartition("\\")
        file_mask = _bat_set_value(_wildcard_mask(filename))
        base_lines = [
            "rem The executable name is not ASCII: resolve it through the file",
            "rem system with a ? mask instead of writing it into this script.",
            'set "PORTABLE_TARGET="',
            f'for %%F in ("%PORTABLE_ROOT%\\{mask}") do '
            'if not defined PORTABLE_TARGET set "PORTABLE_TARGET=%%~fF"',
            "if not defined PORTABLE_TARGET for /f \"delims=\" %%F in "
            f"('dir /b /s /a-d \"%PORTABLE_ROOT%\\{_bat_set_value(_win_rel(directory))}\\{file_mask}\" 2^>nul') do "
            'if not defined PORTABLE_TARGET set "PORTABLE_TARGET=%%~fF"',
            'if not defined PORTABLE_TARGET set "PORTABLE_TARGET=%PORTABLE_ROOT%\\'
            + mask + '"',
        ]

    # Поддержка переопределения через --target / --launcher / --config
    custom_lines = [
        'if defined PORTABLE_CUSTOM_TARGET (',
        '  if exist "%PORTABLE_ROOT%\\%PORTABLE_CUSTOM_TARGET%" (',
        '    set "PORTABLE_TARGET=%PORTABLE_ROOT%\\%PORTABLE_CUSTOM_TARGET%"',
        '  ) else if exist "%PORTABLE_CUSTOM_TARGET%" (',
        '    set "PORTABLE_TARGET=%PORTABLE_CUSTOM_TARGET%"',
        '  ) else if exist "%PORTABLE_ROOT%\\App\\%PORTABLE_CUSTOM_TARGET%" (',
        '    set "PORTABLE_TARGET=%PORTABLE_ROOT%\\App\\%PORTABLE_CUSTOM_TARGET%"',
        '  )',
        ')',
    ]
    return "\n".join(base_lines + custom_lines)


def usable_registry_keys(keys: Sequence[str]) -> List[str]:
    """Оставляет ключи, которые можно безопасно записать в .bat литералом."""
    result: List[str] = []
    for key in keys:
        if not key or not is_ascii_safe(key):
            continue
        if any(ch in key for ch in '"%<>|&^'):
            continue
        if key not in result:
            result.append(key)
        if len(result) >= MAX_REGISTRY_KEYS:
            break
    return result


def consolidate_root_keys(keys: Sequence[str]) -> List[str]:
    """Возвращает минимальный набор корневых ключей для безопасного экспорта/импорта.

    Если в списке есть 'HKCU\\Software\\Vendor' и 'HKCU\\Software\\Vendor\\App',
    экспорт 'HKCU\\Software\\Vendor' уже рекурсивно покрывает все дочерние ветки.
    """
    cleaned = [k.rstrip("\\") for k in keys if k and is_ascii_safe(k)]
    cleaned = sorted(set(cleaned), key=lambda s: (s.count("\\"), s.lower()))
    roots: List[str] = []
    for k in cleaned:
        parts = k.split("\\")
        if len(parts) <= 2:
            roots.append(k)
            continue
        is_sub = False
        for root in roots:
            if k.lower() == root.lower() or k.lower().startswith(root.lower() + "\\"):
                is_sub = True
                break
        if not is_sub:
            roots.append(k)
    return usable_registry_keys(roots)


def _registry_load_block(cfg: LauncherConfig) -> str:
    if not cfg.apply_registry:
        return "rem (registry support is disabled for this portable app)\ngoto :eof"

    lines: List[str] = [
        'if not defined PORTABLE_REGISTRY goto :eof',
        'set "PORTABLE_SESSION_FOUND="',
        'for %%F in ("%PORTABLE_REG_SESSION%\\*.reg") do set "PORTABLE_SESSION_FOUND=1"',
    ]

    # Состояние определяется на ЭТОМ ПК, а не на машине сборки. Старый код
    # удалял registry_created_keys даже тогда, когда такой ключ уже существовал
    # у пользователя: после выхода исчезали чужие Classes/ассоциации. Теперь:
    # backup = ключ был; .absent = query до импорта подтвердил отсутствие;
    # ни файла = состояние неизвестно, удалять его на выходе запрещено.
    keys = consolidate_root_keys(cfg.registry_keys)
    for index, key in enumerate(keys):
        backup = f'%PORTABLE_REG_BACKUP%\\k{index:02d}.reg'
        absent = f'%PORTABLE_REG_BACKUP%\\k{index:02d}.absent'
        lines += [
            f'if not exist "{backup}" (',
            f'  if not exist "{absent}" (',
            f'    reg export "{key}" "{backup}" /y >nul 2>&1',
            f'    if not exist "{backup}" (',
            f'      reg query "{key}" >nul 2>&1',
            '      if errorlevel 1 (',
            f'        type nul >"{absent}"',
            '      )',
            '    )',
            '  )',
            ')',
        ]

    # Настройки прошлого запуска имеют приоритет над исходным снимком.
    initial = '%PORTABLE_ROOT%\\' + _bat_set_value(cfg.reg_file_name)
    machine = '%PORTABLE_ROOT%\\' + _bat_set_value(cfg.machine_reg_file_name)
    lines += [
        'if defined PORTABLE_SESSION_FOUND (',
        '  rem Always seed required HKLM install data. A previous normal game',
        '  rem run may have saved only HKCU/VirtualStore files; skipping the',
        '  rem machine seed made a later Configurator still see no installation.',
        f'  if exist "{machine}" call :portable_registry_import "{machine}"',
        '  for %%F in ("%PORTABLE_REG_SESSION%\\*.reg") do '
        'call :portable_registry_import "%%~fF"',
        '  goto :eof',
        ')',
        f'if exist "{initial}" call :portable_registry_import "{initial}"',
        'rem HKLM entries need administrator rights; keep them in a separate',
        'rem file so a failure here cannot abort the user-level import.',
        f'if exist "{machine}" call :portable_registry_import "{machine}"',
        'goto :eof',
    ]
    return "\n".join(lines)


def _registry_save_block(cfg: LauncherConfig) -> str:
    if not cfg.apply_registry:
        return "goto :eof"
    keys = consolidate_root_keys(cfg.registry_keys)
    if not keys:
        return "goto :eof"

    lines: List[str] = [
        'if not defined PORTABLE_REGISTRY goto :eof',
        'if not defined PORTABLE_RESTORE goto :eof',
        'rem Save what the program wrote back into the portable folder, then',
        'rem leave this computer exactly as it was found.',
    ]
    for index, key in enumerate(keys):
        session = f'%PORTABLE_REG_SESSION%\\k{index:02d}.reg'
        backup = f'%PORTABLE_REG_BACKUP%\\k{index:02d}.reg'
        absent = f'%PORTABLE_REG_BACKUP%\\k{index:02d}.absent'
        lines.append(f'del /f /q "{session}" >nul 2>&1')
        lines.append(f'reg export "{key}" "{session}" /y >nul 2>&1')
        # Абсолютный путь этой папки заменяем маркером, иначе на следующем
        # компьютере (другая буква диска) настройки укажут в никуда.
        lines.append(f'if exist "{session}" call :portable_registry_pack "{session}"')
        lines += [
            f'if exist "{backup}" call :portable_registry_restore_existing '
            f'"{backup}" "{session}" {index:02d}',
            f'if not exist "{backup}" if exist "{absent}" (',
            f'  reg delete "{key}" /f >nul 2>&1',
            f'  if not errorlevel 1 del /f /q "{absent}" >nul 2>&1',
            ')',
        ]
    lines.append("goto :eof")
    return "\n".join(lines)


def _machine_elevation_block(cfg: LauncherConfig) -> str:
    """UAC только для целей, которым действительно нужен захваченный HKLM."""
    if not cfg.machine_reg_file_name:
        return "goto :eof"
    machine = _bat_set_value(cfg.machine_reg_file_name)
    # Old games read their own install path from HKLM and exit with code 1 when
    # it is missing (The Witcher and other GOG re-releases behave exactly like
    # that). VirtualStore only helps un-manifested programs, so when the
    # captured HKLM keys are really absent here, the machine file must be
    # imported for real - which needs administrator rights for this run.
    machine_keys = [
        key for key in consolidate_root_keys(cfg.registry_keys)
        if key.upper().startswith("HKLM\\") or key.upper().startswith("HKEY_LOCAL_MACHINE\\")
    ]
    probe: List[str] = []
    if machine_keys:
        probe.append(f'if exist "%PORTABLE_ROOT%\\{machine}" (')
        for key in machine_keys:
            probe.append(
                f'  reg query "{key}" >nul 2>&1 || '
                'set "PORTABLE_MACHINE_REGISTRY=1"'
            )
        probe.append(')')
    return "\n".join([
        *probe,
        'if not defined PORTABLE_MACHINE_REGISTRY goto :eof',
        'if defined PORTABLE_ELEVATED goto :eof',
        f'if not exist "%PORTABLE_ROOT%\\{machine}" goto :eof',
        'net session >nul 2>&1',
        'if not errorlevel 1 goto :eof',
        'set "PORTABLE_SELF=%~f0"',
        'set "PORTABLE_ELEVATION_TARGET=%PORTABLE_TARGET%"',
        'echo This portable program keeps its installation entries in the',
        'echo machine registry (HKLM); on this PC those entries are missing.',
        'echo Requesting administrator rights for this run only...',
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "$q=[char]34; $a=\'/d /c call \'+$q+$env:PORTABLE_SELF+$q+\' --nopause --elevated --machine-registry --target \'+$q+$env:PORTABLE_ELEVATION_TARGET+$q; $p=Start-Process -FilePath $env:ComSpec -ArgumentList $a -Verb RunAs -WindowStyle Normal -Wait -PassThru; exit $p.ExitCode"',
        'set "PORTABLE_RELAUNCH_RC=%ERRORLEVEL%"',
        'set "PORTABLE_RELAUNCHED=1"',
        'if "%PORTABLE_RELAUNCH_RC%" == "0" goto :eof',
        'echo.',
        'if "%PORTABLE_RELAUNCH_RC%" == "1223" goto portable_relaunch_declined',
        'if "%PORTABLE_RELAUNCH_RC%" == "14001" goto portable_relaunch_sxs',
        'echo [ERROR] The elevated run finished with exit code '
        '%PORTABLE_RELAUNCH_RC%.',
        'echo Administrator rights WERE granted for that run, so this is not',
        'echo a permission problem: the program itself failed to start.',
        'echo Run this file from an already open cmd window to read the exact',
        'echo error message the program printed above, and see portablizer.log',
        'echo and PortableData for details.',
        'goto portable_relaunch_failed',
        ':portable_relaunch_declined',
        'echo [ERROR] Administrator rights were declined at the UAC prompt.',
        'echo They are needed only to import the captured installation entries',
        'echo into the machine registry (HKLM) for this single run. Without',
        'echo them this program cannot find its own install data and quits.',
        'echo Run again and allow the request - or use --no-registry.',
        'goto portable_relaunch_failed',
        ':portable_relaunch_sxs',
        'echo [ERROR] Windows refused to start the program (error 14001):',
        'echo the side-by-side configuration is incorrect. The Visual C++',
        'echo 2005/2008 runtime this program was built with is missing here.',
        f'echo Fix: run {REDIST_DIR_NAME}\\{REDIST_SCRIPT_NAME} from this folder - it puts',
        'echo the needed packages in silently. Without that package the',
        'echo program cannot start at all. Details: redistributables.txt.',
        ':portable_relaunch_failed',
        'if not "%PORTABLE_PAUSE%" == "never" pause',
        'goto :eof',
    ])


_DOCUMENTS_USER_KEY = (
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
)
_DOCUMENTS_LEGACY_KEY = (
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"
)
_DOCUMENTS_GUID = "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"


def _documents_load_block(cfg: LauncherConfig) -> str:
    """Временно направляет WinAPI Known Folder Documents внутрь портатива."""
    if not cfg.redirect_known_folders:
        return "goto :eof"
    return "\n".join([
        'set "PORTABLE_DOC_USER_BACKUP=%PORTABLE_REG_BACKUP%\\shell-user.reg"',
        'set "PORTABLE_DOC_LEGACY_BACKUP=%PORTABLE_REG_BACKUP%\\shell-legacy.reg"',
        'rem Recover an interrupted previous run before taking a new backup.',
        'if exist "%PORTABLE_DOC_USER_BACKUP%" call :portable_documents_restore',
        'if not defined PORTABLE_REGISTRY goto :eof',
        f'reg export "{_DOCUMENTS_USER_KEY}" "%PORTABLE_DOC_USER_BACKUP%" /y >nul 2>&1',
        'if not exist "%PORTABLE_DOC_USER_BACKUP%" goto :eof',
        f'reg add "{_DOCUMENTS_USER_KEY}" /v "Personal" /t REG_EXPAND_SZ /d "%PORTABLE_DOCUMENTS%" /f >nul 2>&1',
        f'reg add "{_DOCUMENTS_USER_KEY}" /v "{_DOCUMENTS_GUID}" /t REG_EXPAND_SZ /d "%PORTABLE_DOCUMENTS%" /f >nul 2>&1',
        f'reg export "{_DOCUMENTS_LEGACY_KEY}" "%PORTABLE_DOC_LEGACY_BACKUP%" /y >nul 2>&1',
        'if exist "%PORTABLE_DOC_LEGACY_BACKUP%" (',
        f'  reg add "{_DOCUMENTS_LEGACY_KEY}" /v "Personal" /t REG_SZ /d "%PORTABLE_DOCUMENTS%" /f >nul 2>&1',
        f'  reg add "{_DOCUMENTS_LEGACY_KEY}" /v "{_DOCUMENTS_GUID}" /t REG_SZ /d "%PORTABLE_DOCUMENTS%" /f >nul 2>&1',
        ')',
        'goto :eof',
    ])


def _documents_restore_block(cfg: LauncherConfig) -> str:
    if not cfg.redirect_known_folders:
        return "goto :eof"
    return "\n".join([
        'if not defined PORTABLE_DOC_USER_BACKUP set "PORTABLE_DOC_USER_BACKUP=%PORTABLE_REG_BACKUP%\\shell-user.reg"',
        'if not defined PORTABLE_DOC_LEGACY_BACKUP set "PORTABLE_DOC_LEGACY_BACKUP=%PORTABLE_REG_BACKUP%\\shell-legacy.reg"',
        'if exist "%PORTABLE_DOC_USER_BACKUP%" (',
        f'  reg delete "{_DOCUMENTS_USER_KEY}" /v "Personal" /f >nul 2>&1',
        f'  reg delete "{_DOCUMENTS_USER_KEY}" /v "{_DOCUMENTS_GUID}" /f >nul 2>&1',
        '  reg import "%PORTABLE_DOC_USER_BACKUP%" >nul 2>&1',
        '  del /f /q "%PORTABLE_DOC_USER_BACKUP%" >nul 2>&1',
        ')',
        'if exist "%PORTABLE_DOC_LEGACY_BACKUP%" (',
        f'  reg delete "{_DOCUMENTS_LEGACY_KEY}" /v "Personal" /f >nul 2>&1',
        f'  reg delete "{_DOCUMENTS_LEGACY_KEY}" /v "{_DOCUMENTS_GUID}" /f >nul 2>&1',
        '  reg import "%PORTABLE_DOC_LEGACY_BACKUP%" >nul 2>&1',
        '  del /f /q "%PORTABLE_DOC_LEGACY_BACKUP%" >nul 2>&1',
        ')',
        'goto :eof',
    ])


#: Максимум записей сквозных сохранений, обслуживаемых BAT-лончером. Всё
#: остальное делает LaunchPortable.exe: он умеет и поиск новых папок, и
#: сравнение по времени файла, а не целого каталога.
MAX_SAVE_ENTRIES = 12


def _bat_save_paths(entry: Dict[str, object]) -> "tuple":
    """(хранилище, спутники) в терминах переменных BAT — или ничего."""
    store = str(entry.get("store", "")).replace("/", "\\").strip("\\")
    if not store or not is_ascii_safe(store):
        return "", []
    store_path = f"%PORTABLE_ROOT%\\{store}"
    satellites: List[str] = []

    host = str(entry.get("host", "")).replace("/", "\\").strip("\\")
    if host and is_ascii_safe(host):
        head, _, tail = host.partition("\\")
        if head.lower() == "documents":
            satellites.append(f"%PORTABLE_HOST_DOCUMENTS%\\{tail}"
                              if tail else "%PORTABLE_HOST_DOCUMENTS%")
        else:
            satellites.append(f"%PORTABLE_HOST_PROFILE%\\{host}")

    portable = str(entry.get("portable", "")).replace("/", "\\").strip("\\")
    if portable and is_ascii_safe(portable):
        satellites.append(f"%PORTABLE_ROOT%\\{portable}")
    return store_path, satellites


def _bat_copy_lines(source: str, destination: str,
                    patterns: Sequence[str]) -> List[str]:
    """xcopy /D копирует только то, что новее приёмника, — это и нужно."""
    lines: List[str] = []
    usable = [str(p).replace("/", "\\").strip("\\") for p in patterns
              if str(p) and is_ascii_safe(str(p))]
    if not usable:
        lines.append(
            f'if exist "{source}\\" xcopy "{source}" "{destination}\\" '
            "/D /E /I /Y /Q >nul 2>&1")
        return lines
    for pattern in usable:
        if any(ch in pattern for ch in "*?"):
            lines.append(
                f'if exist "{source}\\" xcopy "{source}\\{pattern}" '
                f'"{destination}\\" /D /Y /Q >nul 2>&1')
        else:
            lines.append(
                f'if exist "{source}\\{pattern}\\" xcopy '
                f'"{source}\\{pattern}" "{destination}\\{pattern}\\" '
                "/D /E /I /Y /Q >nul 2>&1")
    return lines


def _saves_block(cfg: LauncherConfig, direction: str) -> str:
    """Сведение сохранений в запасном BAT-лончере.

    ``direction='in'``  — забрать в портатив то, что появилось мимо лончера
    (прямой запуск ``App\\Game.exe`` пишет в настоящий профиль Windows).
    ``direction='out'`` — вернуть обновлённое наружу для записей с
    двусторонним обменом, чтобы прямой запуск увидел новые сейвы.
    """
    data = cfg.shared_saves or {}
    if not data.get("enabled"):
        return "goto :eof"
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list) or not raw_entries:
        return "goto :eof"

    lines: List[str] = []
    for entry in raw_entries[:MAX_SAVE_ENTRIES]:
        if not isinstance(entry, dict):
            continue
        if direction == "out" and str(entry.get("direction", "both")) != "both":
            continue
        store, satellites = _bat_save_paths(entry)
        if not store or not satellites:
            continue
        patterns = entry.get("patterns")
        patterns = [str(p) for p in patterns] if isinstance(patterns, list) \
            else []
        for satellite in satellites:
            source, destination = ((satellite, store) if direction == "in"
                                   else (store, satellite))
            lines.extend(_bat_copy_lines(source, destination, patterns))
    if not lines:
        return "goto :eof"
    header = ("rem Take into the portable folder everything that was saved "
              "past this launcher." if direction == "in"
              else "rem Hand the updated files back so a direct start of the "
                   "EXE sees them too.")
    return "\n".join([header, *lines, "goto :eof"])


_BAT_TEMPLATE = r"""@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem Prefer the windowed EXE launcher when it is available. Launch.bat remains
rem a full console fallback for recovery/debugging; force it with --bat-fallback.
set "PORTABLE_USE_EXE_LAUNCHER=1"
if /i "%~1" == "--bat-fallback" (
  set "PORTABLE_USE_EXE_LAUNCHER="
  shift
)
if /i "%~1" == "--help" set "PORTABLE_USE_EXE_LAUNCHER="
if /i "%~1" == "/?" set "PORTABLE_USE_EXE_LAUNCHER="
if /i "%~1" == "--list" set "PORTABLE_USE_EXE_LAUNCHER="
if /i "%~1" == "--menu" set "PORTABLE_USE_EXE_LAUNCHER="
if /i "%~1" == "--pause" set "PORTABLE_USE_EXE_LAUNCHER="
if /i "%~1" == "--nopause" set "PORTABLE_USE_EXE_LAUNCHER="
if /i "%~1" == "--no-registry" set "PORTABLE_USE_EXE_LAUNCHER="
if /i "%~1" == "--keep-registry" set "PORTABLE_USE_EXE_LAUNCHER="
if /i "%~1" == "--reset" set "PORTABLE_USE_EXE_LAUNCHER="
if /i "%~1" == "--diagnose" set "PORTABLE_USE_EXE_LAUNCHER="
if "%~1" == "--" set "PORTABLE_USE_EXE_LAUNCHER="
if defined PORTABLE_USE_EXE_LAUNCHER if exist "%~dp0App\LaunchPortable.exe" (
  start "" "%~dp0App\LaunchPortable.exe" %*
  call :portable_exe_launcher_watch
  rem Never fall through here. A GUI application can legitimately hand off
  rem to another process and let LaunchPortable.exe exit before this check.
  rem A slow EXE start can also make tasklist temporarily report nothing.
  rem Starting the console path in either case creates a SECOND instance with
  rem a different environment and bypasses BrowserLoginBridge. Recovery is
  rem explicit: Launch.bat --bat-fallback.
  endlocal
  exit /b 0
)
rem ===========================================================================
rem  {title} - portable launcher generated by Portablizer {version}
rem
rem  This script is deliberately pure ASCII and never calls "chcp".
rem  cmd.exe re-reads a batch file by BYTE offset: a codepage switch or a
rem  multi-byte character shifts that offset, the interpreter starts reading
rem  commands from the middle of a line and the window closes instantly with
rem  no message at all. Keep every literal in this file ASCII-only.
rem
rem  Usage:
rem    Launch.bat [options] [-- program arguments]
rem      --target <path>   run a specific target executable inside the sandbox
rem      --launcher        run the program's preinstalled launcher (if present)
rem      --config          run the configuration/settings tool (if present)
rem      --menu            show interactive menu to choose which program to run
rem      --list            list all detected runnable executables
rem      --nopause         never wait for a key press
rem      --pause           always wait for a key press before closing
rem      --no-registry     do not touch the registry at all
rem      --keep-registry   keep imported settings in the registry after exit
rem      --reset           forget the saved session settings and start clean
rem      --bat-fallback    force this console BAT instead of LaunchPortable.exe
rem      --diagnose        write a diagnostics report and show where it is
rem      --no-ui           no dialog boxes (automated runs)
rem      --help            show this help
rem ===========================================================================

set "PORTABLE_PAUSE=auto"
set "PORTABLE_REGISTRY=1"
set "PORTABLE_RESTORE=1"
set "PORTABLE_RESET="
set "PORTABLE_ARGS="
set "PORTABLE_RC=0"
set "PORTABLE_CUSTOM_TARGET="
set "PORTABLE_MENU="
set "PORTABLE_MACHINE_REGISTRY="
set "PORTABLE_ELEVATED="

:portable_parse
if "%~1" == "" goto portable_parsed
if /i "%~1" == "--help" goto portable_help
if /i "%~1" == "/?" goto portable_help
if /i "%~1" == "--list" goto portable_list
if /i "%~1" == "--nopause" (
  set "PORTABLE_PAUSE=never"
  shift
  goto portable_parse
)
if /i "%~1" == "--pause" (
  set "PORTABLE_PAUSE=always"
  shift
  goto portable_parse
)
if /i "%~1" == "--no-registry" (
  set "PORTABLE_REGISTRY="
  shift
  goto portable_parse
)
if /i "%~1" == "--keep-registry" (
  set "PORTABLE_RESTORE="
  shift
  goto portable_parse
)
if /i "%~1" == "--reset" (
  set "PORTABLE_RESET=1"
  shift
  goto portable_parse
)
if /i "%~1" == "--diagnose" (
  shift
  echo Collecting portable diagnostics...
  if exist "%~dp0App\{exe_launcher}" (
    "%~dp0App\{exe_launcher}" --diagnose
  ) else (
    echo App\{exe_launcher} not found - nothing can collect the report.
  )
  if not "%~1" == "--nopause" pause
  endlocal
  exit /b 0
)
if /i "%~1" == "--bat-fallback" (
  shift
  goto portable_parse
)
if /i "%~1" == "--menu" (
  set "PORTABLE_MENU=1"
  shift
  goto portable_parse
)
rem Internal switches used by generated companion launchers.
if /i "%~1" == "--machine-registry" (
  set "PORTABLE_MACHINE_REGISTRY=1"
  shift
  goto portable_parse
)
if /i "%~1" == "--elevated" (
  set "PORTABLE_ELEVATED=1"
  shift
  goto portable_parse
)
{launcher_arg_block}
{config_arg_block}
if /i "%~1" == "--target" (
  set "PORTABLE_CUSTOM_TARGET=%~2"
  shift
  shift
  goto portable_parse
)
if "%~1" == "--" (
  shift
  goto portable_rest
)
set "PORTABLE_ARGS=%PORTABLE_ARGS% %1"
shift
goto portable_parse

:portable_rest
if "%~1" == "" goto portable_parsed
set "PORTABLE_ARGS=%PORTABLE_ARGS% %1"
shift
goto portable_rest

:portable_parsed
title {title} (portable)

rem --- Root of the portable folder (works from any drive letter) -------------
for %%I in ("%~dp0.") do set "PORTABLE_ROOT=%%~fI"
set "PORTABLE_DATA=%PORTABLE_ROOT%\{data_dir_name}"
set "PORTABLE_REG_SESSION=%PORTABLE_DATA%\Registry"
set "PORTABLE_REG_BACKUP=%PORTABLE_DATA%\RegistryHostBackup"
rem Placeholder standing in for this folder inside the captured settings.
set "PORTABLE_REG_MARKER={root_token}"

rem --- Moved to another disk since the last run? ------------------------------
rem Our own files keep only relative paths and the captured registry keeps the
rem {root_token} marker, so the folder itself moves fine. Settings written by the
rem program are a different story: their format is not ours, so an absolute
rem path cannot be made relative. The EXE launcher stores the last known root in
rem {data_dir_name}\portable-root.txt and rewrites stale absolute paths itself;
rem here we only delegate that job (cmd cannot compare non-ASCII paths byte by
rem byte). Called from a subroutine on purpose: %VAR% inside a parenthesised
rem block is expanded when the block is parsed, before the for loop fills it.
call :portable_paths_check

rem --- The REAL profile of this PC, remembered before the redirect ----------
rem Shared saves need it: a direct start of the program inside App writes into
rem the real Documents folder, the launcher writes inside the portable folder.
rem Both have to end up in the same place, so the real path is captured here,
rem while the variables below still point at this computer.
set "PORTABLE_HOST_PROFILE=%USERPROFILE%"
set "PORTABLE_HOST_APPDATA=%APPDATA%"
set "PORTABLE_HOST_LOCALAPPDATA=%LOCALAPPDATA%"
set "PORTABLE_HOST_DOCUMENTS=%USERPROFILE%\Documents"
rem On modern Windows the Documents folder is often moved into OneDrive. The
rem EXE launcher asks the Known Folder API and is always right; this console
rem fallback checks the two usual places instead.
if not exist "%PORTABLE_HOST_DOCUMENTS%\" if exist "%USERPROFILE%\OneDrive\Documents\" set "PORTABLE_HOST_DOCUMENTS=%USERPROFILE%\OneDrive\Documents"
if not exist "%PORTABLE_HOST_DOCUMENTS%\" if defined OneDrive if exist "%OneDrive%\Documents\" set "PORTABLE_HOST_DOCUMENTS=%OneDrive%\Documents"

rem --- Redirect the user profile into the portable folder --------------------
set "APPDATA=%PORTABLE_DATA%\AppData\Roaming"
set "LOCALAPPDATA=%PORTABLE_DATA%\AppData\Local"
set "USERPROFILE=%PORTABLE_DATA%\User"
set "TEMP=%PORTABLE_DATA%\Temp"
set "TMP=%PORTABLE_DATA%\Temp"
set "PROGRAMDATA=%PORTABLE_DATA%\ProgramData"
set "ALLUSERSPROFILE=%PORTABLE_DATA%\ProgramData"
set "PUBLIC=%PORTABLE_DATA%\Public"
set "PORTABLE_DOCUMENTS=%PORTABLE_DATA%\User\Documents"
set "PORTABLE_APP=1"

rem HOMEDRIVE/HOMEPATH only make sense for a real drive letter, never for UNC.
if "%PORTABLE_ROOT:~1,1%" == ":" (
  set "HOMEDRIVE=%PORTABLE_ROOT:~0,2%"
  set "HOMEPATH=%PORTABLE_DATA:~2%\User"
)

rem Pre-create the whole profile tree. Some programs (game DRM/Steam emulators
rem in particular) create their data folder without making intermediate
rem directories first: if the parent is missing they abort with an obscure
rem message such as "Internal error 0x06: System error!". Creating the usual
rem folders up front keeps those programs happy.
for %%D in (
  "%PORTABLE_DATA%"
  "%APPDATA%"
  "%LOCALAPPDATA%"
  "%LOCALAPPDATA%\Temp"
  "%USERPROFILE%"
  "%TEMP%"
  "%PROGRAMDATA%"
  "%PUBLIC%"
  "%USERPROFILE%\Documents"
  "%USERPROFILE%\Documents\My Games"
  "%USERPROFILE%\Desktop"
  "%USERPROFILE%\Downloads"
  "%USERPROFILE%\Saved Games"
  "%USERPROFILE%\AppData\Roaming"
  "%USERPROFILE%\AppData\Local"
  "%USERPROFILE%\AppData\LocalLow"
  "%PUBLIC%\Documents"
  "%PUBLIC%\Desktop"
  "%PUBLIC%\Downloads"
  "%PORTABLE_REG_SESSION%"
  "%PORTABLE_REG_BACKUP%"
) do if not exist "%%~D" mkdir "%%~D" >nul 2>&1

rem Edge WebView2 (Ollama tray GUI, Wails, ...) looks up the evergreen
rem runtime under %LOCALAPPDATA%\Microsoft\EdgeWebView. After the redirect
rem above that folder is empty, the tray still draws, and every menu item
rem that should open a window hangs the icon. Junction the host runtime
rem back in, and tell WebView2 where the browser bits live.
if defined PORTABLE_HOST_LOCALAPPDATA if exist "%PORTABLE_HOST_LOCALAPPDATA%\Microsoft\EdgeWebView\" (
  if not exist "%LOCALAPPDATA%\Microsoft" mkdir "%LOCALAPPDATA%\Microsoft" >nul 2>&1
  if not exist "%LOCALAPPDATA%\Microsoft\EdgeWebView\" (
    mklink /J "%LOCALAPPDATA%\Microsoft\EdgeWebView" "%PORTABLE_HOST_LOCALAPPDATA%\Microsoft\EdgeWebView" >nul 2>&1
  )
  for /d %%V in ("%PORTABLE_HOST_LOCALAPPDATA%\Microsoft\EdgeWebView\Application\*") do if exist "%%~fV\msedgewebview2.exe" set "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER=%%~fV"
)

if defined PORTABLE_RESET del /f /q "%PORTABLE_REG_SESSION%\*.reg" >nul 2>&1

rem --- Local dependencies first in PATH --------------------------------------
{path_lines}

rem --- Custom environment variables ------------------------------------------
{env_lines}

rem --- Locate the program -----------------------------------------------------
{target_lines}

if defined PORTABLE_MENU goto portable_show_menu
goto portable_target_ready

:portable_show_menu
{menu_block}

:portable_target_ready
if not exist "%PORTABLE_TARGET%" (
  echo [ERROR] Program not found:
  echo   "%PORTABLE_TARGET%"
  echo.
  echo The portable folder looks incomplete. Copy the WHOLE folder,
  echo not just this file, and keep the App subfolder next to it.
  if not "%PORTABLE_PAUSE%" == "never" pause
  endlocal
  exit /b 1
)

for %%I in ("%PORTABLE_TARGET%") do set "PORTABLE_TARGET_DIR=%%~dpI"

rem --- Captured HKLM data: elevation FIRST, before anything that needs it ---
rem Old games read their install folder from HKLM and quit silently when it is
rem missing, and VirtualStore does not help manifest-aware programs. When the
rem captured machine keys really are absent here, this run is relaunched once
rem through UAC for the explicitly configured machine-registry import.
rem Runtime packages are never installed automatically by the launcher.
call :portable_elevate_for_machine
if defined PORTABLE_RELAUNCHED (
  endlocal & exit /b %PORTABLE_RELAUNCH_RC%
)

rem --- Microsoft runtime components (VC++, DirectX, ...) ---------------------
rem Windows only reports "the program can't start because MSVCR110.dll is
rem missing" after the fact; an invalid side-by-side setup reports even later,
rem as error 14001 at start. Name missing packages and explain the manual fix;
rem do not install anything without the user's explicit action.
call :portable_check_runtime

rem --- Network components (VPN drivers and companion services) --------------
rem Checked WITHOUT elevation; UAC appears only when this PC really lacks
rem something (a clean PC, or a fresh Windows reinstall). Same driver that
rem "the other" VPN app uses is never reinstalled or removed.
call :portable_netstack_setup

call :portable_saves_import
call :portable_documents_load
call :portable_registry_load

pushd "%PORTABLE_TARGET_DIR%" 2>nul
echo Starting {title} from the portable folder...
"%PORTABLE_TARGET%" {target_args}%PORTABLE_ARGS%
set "PORTABLE_RC=%ERRORLEVEL%"
popd

rem Official launchers (game launcher windows, GOG splash screens) start the
rem real program and exit immediately. Restoring the registry at that moment
rem would pull the install keys out from under the program that is just
rem starting, so wait while anything from this folder is still running.
call :portable_wait_children

rem The services this portable registered on THIS PC go away with the
rem session; the shared driver package stays (like VC++ runtimes do).
call :portable_netstack_teardown

call :portable_registry_save
call :portable_documents_restore
call :portable_saves_export

rem Error 14001 deserves its own explanation: it is never about registry or
rem rights, it is the missing Visual C++ runtime the program was built with.
if "%PORTABLE_RC%" == "14001" (
  echo.
  echo [ERROR 14001] Windows could not apply the program's side-by-side
  echo configuration. The Visual C++ 2005/2008 runtime the program was built
  echo with is not available to it, so it did not start at all.
  echo Fix once: run {redist_dir}\{redist_script} from this folder - it puts
  echo the needed packages in silently, with a single UAC prompt.
  echo Details and download links: redistributables.txt
)
if not "%PORTABLE_RC%" == "0" if not "%PORTABLE_RC%" == "14001" (
  echo.
  echo [WARNING] The program exited with code %PORTABLE_RC%.
  echo If it did not start at all, run this file from an open cmd window
  echo to read the messages above.
)
if "%PORTABLE_PAUSE%" == "always" pause
if "%PORTABLE_PAUSE%" == "auto" if not "%PORTABLE_RC%" == "0" pause
endlocal & exit /b %PORTABLE_RC%

rem ===========================================================================
rem  Subroutines
rem ===========================================================================

:portable_help
echo {title} - portable launcher
echo.
echo   Launch.bat [options] [-- program arguments]
echo.
echo     --target ^<path^>   run a specific target executable inside the sandbox
echo     --launcher        run the program's preinstalled launcher (if present)
echo     --config          run the configuration/settings tool (if present)
echo     --menu            show interactive menu to choose which program to run
echo     --list            list all detected runnable executables
echo     --nopause         never wait for a key press
echo     --pause           always wait for a key press before closing
echo     --no-registry     do not touch the registry at all
echo     --keep-registry   keep imported settings in the registry after exit
echo     --reset           forget the saved session settings and start clean
echo     --bat-fallback    force this console BAT instead of LaunchPortable.exe
echo     --diagnose        write a diagnostics report and show where it is
echo     --no-ui           no dialog boxes (automated runs)
echo     --help            show this help
echo.
echo All settings stay inside the {data_dir_name} folder next to this file.
endlocal & exit /b 0

:portable_list
echo ===========================================================================
echo  {title} (portable) - Detected Executables:
echo ===========================================================================
{list_items}
echo ===========================================================================
endlocal & exit /b 0

:portable_check_runtime
{runtime_check}

:portable_netstack_setup
{netstack_setup}

:portable_netstack_teardown
{netstack_teardown}

:portable_need_dll
rem %1 = library, %2 = package that provides it, %3 = where to get it,
rem %4 = private assembly manifest (VC++ 2005/2008 only), %5 = WinSxS probe.
rem A library next to the program or in the Windows folders is fine; only a
rem really missing one is reported.
if not "%~5" == "" goto portable_need_sxs_dll
if exist "%PORTABLE_TARGET_DIR%%~1" goto :eof
if exist "%PORTABLE_ROOT%\App\%~1" goto :eof
if exist "%SystemRoot%\System32\%~1" goto :eof
if exist "%SystemRoot%\SysWOW64\%~1" goto :eof
goto portable_need_dll_missing
:portable_need_sxs_dll
rem VC++ 2005/2008 exist ONLY as side-by-side assemblies: their files never
rem live in System32, a bare DLL next to the program is ignored by Windows
rem unless a matching private manifest sits beside it, and a DLL without that
rem manifest produces error 14001, not a "file not found" box. So check the
rem manifest + library pair first, and the WinSxS folders by wildcard.
if exist "%PORTABLE_TARGET_DIR%%~4" if exist "%PORTABLE_TARGET_DIR%%~1" goto :eof
if exist "%PORTABLE_ROOT%\App\%~4" if exist "%PORTABLE_ROOT%\App\%~1" goto :eof
if exist "%SystemRoot%\WinSxS\%~5*" goto :eof
:portable_need_dll_missing
if not defined PORTABLE_RUNTIME_MISSING (
  echo.
  echo [WARNING] This PC is missing Microsoft runtime components:
)
set "PORTABLE_RUNTIME_MISSING=1"
echo   - %~1 : %~2
if not "%~3" == "" echo     %~3
goto :eof

:portable_elevate_for_machine
{machine_elevation}

:portable_wait_children
rem Waits while the program is really being used, then frees the folder.
rem
rem Two rules, and the second one is what makes the folder deletable again:
rem   * a process from this folder that owns ANY top-level window (visible
rem     or hidden) means the user is still working - wait as long as it takes.
rem     A tray icon (Ollama and similar) has no MainWindowHandle but still
rem     owns a hidden HWND; that is not a leftover.
rem   * a process WITHOUT any window (updater, crash handler, silent helper)
rem     only gets PORTABLE_IDLE_GRACE seconds. Afterwards it is asked to close
rem     and then terminated. Otherwise it would keep running in the background
rem     after the program was closed, and Windows would refuse to delete the
rem     portable folder.
if not defined PORTABLE_IDLE_GRACE set "PORTABLE_IDLE_GRACE={idle_grace}"
if not defined PORTABLE_KILL_LEFTOVERS set "PORTABLE_KILL_LEFTOVERS={kill_leftovers}"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$r=$env:PORTABLE_ROOT.TrimEnd('\\')+'\\'; $cs='using System;using System.Runtime.InteropServices;public class PortableWins{{public delegate bool CB(IntPtr h,IntPtr l);[DllImport('+[char]34+'user32.dll'+[char]34+')]public static extern bool EnumWindows(CB p,IntPtr l);[DllImport('+[char]34+'user32.dll'+[char]34+')]public static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);[DllImport('+[char]34+'user32.dll'+[char]34+')]public static extern IntPtr FindWindowEx(IntPtr a,IntPtr b,string c,string d);public static bool Has(int id){{bool f=false;EnumWindows((h,l)=>{{uint x;GetWindowThreadProcessId(h,out x);if((int)x==id)f=true;return true;}},IntPtr.Zero);if(f)return true;IntPtr m=(IntPtr)(-3);IntPtr h=IntPtr.Zero;while((h=FindWindowEx(m,h,null,null))!=IntPtr.Zero){{uint x;GetWindowThreadProcessId(h,out x);if((int)x==id)return true;}}return false;}}}}'; try{{ Add-Type -TypeDefinition $cs -ErrorAction Stop }}catch{{}}; function GetPortableProcesses(){{ $a=@(); foreach($p in [Diagnostics.Process]::GetProcesses()){{ if($p.Id -ne $PID){{ $f=''; try{{ $f=$p.Path }}catch{{ $f='' }}; if($f -and $f.StartsWith($r,[StringComparison]::OrdinalIgnoreCase)){{ $a+=$p }} }} }}; return $a }}; function HasUi($p){{ if($p.MainWindowHandle.ToInt64() -ne 0){{ return $true }}; $n=$p.ProcessName.ToLower(); if($n -like '*ollama*' -and $n -notlike '*setup*'){{ return $true }}; try{{ return [PortableWins]::Has($p.Id) }}catch{{ return $false }} }}; $grace=8; $idle=[int]$env:PORTABLE_IDLE_GRACE; if($idle -le 0){{ $idle=20 }}; $t=0; $seen=$false; $q=0; while($t -lt 86400){{ $ps=@(GetPortableProcesses); if($ps.Count -gt 0){{ $seen=$true; $vis=0; foreach($p in $ps){{ if(HasUi $p){{ $vis++ }} }}; if($vis -gt 0){{ $q=0 }} else {{ $q++; if($q -ge $idle){{ break }} }} }} elseif($seen -or $t -ge $grace){{ break }}; Start-Sleep -Seconds 1; $t++ }}; if($env:PORTABLE_KILL_LEFTOVERS -eq '0'){{ exit 0 }}; $ps=@(GetPortableProcesses); if($ps.Count -gt 0){{ foreach($p in $ps){{ try{{ [void]$p.CloseMainWindow() }}catch{{}} }}; Start-Sleep -Seconds 3; foreach($p in @(GetPortableProcesses)){{ try{{ $p.Kill() }}catch{{}} }} }} }}" >nul 2>&1
rem The temp folder of the portable app must not outlive the session: the
rem files installers unpack there (fonts above all) are picked up by Windows
rem services and keep the whole folder locked long after the program is gone.
if exist "%PORTABLE_ROOT%\{data_dir}\Temp" rd /s /q "%PORTABLE_ROOT%\{data_dir}\Temp" >nul 2>&1
if not exist "%PORTABLE_ROOT%\{data_dir}\Temp" md "%PORTABLE_ROOT%\{data_dir}\Temp" >nul 2>&1
goto :eof

:portable_exe_launcher_watch
rem Did App\LaunchPortable.exe actually start?
rem
rem The windowed EXE is the normal way to start the program: this BAT hands
rem over and exits, so the console window is gone in a blink. If the EXE
rem cannot even reach the program (launcher_config.json is broken, the target
rem is not where the config says, the file is blocked by antivirus), it shows
rem a short message box and disappears - and the user sees "the program does
rem not start at all" with no way to find out why. So wait a moment and check
rem whether the launcher process is still there; when it is gone, the caller
rem continues in this console path, which prints every step and stays open.
set "PORTABLE_EXE_ALIVE="
set /a PORTABLE_EXE_TICKS=0
:portable_exe_watch_loop
rem Check FIRST and sleep only between attempts: start already created the
rem process, so a ping-long wait before the first look only kept this console
rem window on the screen while the program was starting behind it.
"%SystemRoot%\System32\tasklist.exe" /fi "IMAGENAME eq {exe_launcher}" 2>nul | "%SystemRoot%\System32\find.exe" /i "{exe_launcher}" >nul
if not errorlevel 1 (
  set "PORTABLE_EXE_ALIVE=1"
  goto :eof
)
set /a PORTABLE_EXE_TICKS+=1 >nul
if %PORTABLE_EXE_TICKS% GEQ 3 goto :portable_exe_watch_failed
"%SystemRoot%\System32\ping.exe" -n 2 127.0.0.1 >nul 2>&1
goto :portable_exe_watch_loop

:portable_exe_watch_failed
echo.
echo [WARNING] App\{exe_launcher} did not stay running long enough to confirm handoff.
echo No second copy is started: the GUI program may still be starting or may
echo have handed off to another process. Use --bat-fallback only for recovery.
if exist "%~dp0{data_dir}\launcher-exe-error.log" (
  echo.
  echo --- App\{exe_launcher}: error log ---
  type "%~dp0{data_dir}\launcher-exe-error.log"
  echo ---------------------------------
)
echo.
echo Full journal:  %~dp0{data_dir}\launcher-run.log
echo Diagnostics:   Launch.bat --diagnose
goto :eof

:portable_paths_check
if not exist "%PORTABLE_ROOT%\App\{exe_launcher}" goto :eof
if not exist "%PORTABLE_DATA%\portable-root.txt" (
  if exist "%PORTABLE_DATA%\portable-root.json" "%PORTABLE_ROOT%\App\{exe_launcher}" --repair-paths >nul 2>&1
  goto :eof
)
set "PORTABLE_ROOT_BEFORE="
for /f "usebackq delims=" %%R in ("%PORTABLE_DATA%\portable-root.txt") do if not defined PORTABLE_ROOT_BEFORE set "PORTABLE_ROOT_BEFORE=%%R"
if not defined PORTABLE_ROOT_BEFORE goto :eof
if /i "%PORTABLE_ROOT%\" == "%PORTABLE_ROOT_BEFORE%" goto :eof
echo The portable folder was moved since the last run.
echo Updating absolute paths inside saved settings to the new location...
"%PORTABLE_ROOT%\App\{exe_launcher}" --repair-paths >nul 2>&1
goto :eof

:portable_saves_import
{saves_import}

:portable_saves_export
{saves_export}

:portable_documents_load
{documents_load}

:portable_documents_restore
{documents_restore}

:portable_registry_load
{registry_load}

:portable_registry_save
{registry_save}

{registry_helpers}"""

_REGISTRY_HELPERS = r""":portable_registry_import
rem Imports %1 after replacing the location marker with this folder, so the
rem settings keep working after the folder moves to another drive or PC.
set "PORTABLE_REG_SRC=%~f1"
set "PORTABLE_REG_OUT=%TEMP%\portable_import_%RANDOM%.reg"
call :portable_registry_rewrite unpack
if exist "%PORTABLE_REG_OUT%" (
  reg import "%PORTABLE_REG_OUT%" >nul 2>&1
  del /f /q "%PORTABLE_REG_OUT%" >nul 2>&1
) else (
  rem The rewrite failed: PowerShell is unavailable or blocked by policy.
  rem Importing the file verbatim would put the literal marker into the
  rem registry - the program would then see an install folder called
  rem "@@PORTABLE_ROOT@@\App" and its own updater would fail with "Error
  rem opening file for writing". Hand the import to the launcher, which
  rem replaces the marker itself.
  if exist "%PORTABLE_ROOT%\App\LaunchPortable.exe" (
    "%PORTABLE_ROOT%\App\LaunchPortable.exe" --import-reg "%~f1" >nul 2>&1
  ) else (
    if not exist "%PORTABLE_DATA%" md "%PORTABLE_DATA%" >nul 2>&1
    echo [registry] skipped the import of a settings file: the location marker could not be replaced. Start the portable through LaunchPortable.exe.>>"%PORTABLE_DATA%\launcher-run.log"
  )
)
goto :eof

:portable_registry_pack
rem Replaces this folder with the location marker before the settings are
rem stored back into the portable folder.
set "PORTABLE_REG_SRC=%~f1"
set "PORTABLE_REG_OUT=%TEMP%\portable_pack_%RANDOM%.reg"
call :portable_registry_rewrite pack
if exist "%PORTABLE_REG_OUT%" (
  copy /y "%PORTABLE_REG_OUT%" "%PORTABLE_REG_SRC%" >nul 2>&1
  del /f /q "%PORTABLE_REG_OUT%" >nul 2>&1
)
goto :eof

:portable_registry_restore_existing
rem %1 = host baseline, %2 = current session export, %3 = key index
set "PORTABLE_REG_BASE=%~f1"
set "PORTABLE_REG_CURRENT=%~f2"
set "PORTABLE_REG_PRUNE=%TEMP%\portable_prune_%~3_%RANDOM%.reg"
del /f /q "%PORTABLE_REG_PRUNE%" >nul 2>&1
call :portable_registry_prune
if exist "%PORTABLE_REG_PRUNE%" (
  reg import "%PORTABLE_REG_PRUNE%" >nul 2>&1
  if not errorlevel 1 (
    reg import "%PORTABLE_REG_BASE%" >nul 2>&1
    if not errorlevel 1 del /f /q "%PORTABLE_REG_BASE%" >nul 2>&1
  )
  del /f /q "%PORTABLE_REG_PRUNE%" >nul 2>&1
) else (
  rem Legacy fallback without PowerShell: restore old values and keep the
  rem baseline if the import fails.
  reg import "%PORTABLE_REG_BASE%" >nul 2>&1
  if not errorlevel 1 del /f /q "%PORTABLE_REG_BASE%" >nul 2>&1
)
goto :eof

:portable_registry_prune
rem Build deletion-only REG for keys/values added after the host backup.
rem The baseline is imported afterwards; it is never deleted before import.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; try { function Read-Reg { param($path); $map=@{}; $section=$null; if(-not [IO.File]::Exists($path)){return $map}; $text=[IO.File]::ReadAllText($path,[Text.Encoding]::Unicode); foreach($line in ($text -split '\r?\n')){ if($line -match '^\[(?!-)(.+)\]\s*$'){ $section=$matches[1]; if(-not $map.ContainsKey($section)){$map[$section]=@{}}; continue }; if($null -ne $section -and $line -match '^(@|\x22(?:\\.|[^\x22])+\x22)\s*='){ $name=$matches[1]; if(-not $map[$section].ContainsKey($name)){$map[$section][$name]=$true} } }; return $map }; $base=Read-Reg $env:PORTABLE_REG_BASE; $current=Read-Reg $env:PORTABLE_REG_CURRENT; $out=@('Windows Registry Editor Version 5.00',''); $added=@{}; foreach($key in ($current.Keys | Sort-Object Length)){ if(-not $base.ContainsKey($key)){ $covered=$false; foreach($parent in $added.Keys){ if($key.StartsWith($parent+'\',[StringComparison]::OrdinalIgnoreCase)){$covered=$true;break} }; if(-not $covered){$added[$key]=$true;$out+='[-'+$key+']';$out+=''} } }; foreach($key in $base.Keys){ if($current.ContainsKey($key)){ $names=@($current[$key].Keys | Where-Object {-not $base[$key].ContainsKey($_)}); if($names.Count -gt 0){$out+='['+$key+']';foreach($name in $names){$out+=$name+'=-'};$out+=''} } }; [IO.File]::WriteAllLines($env:PORTABLE_REG_PRUNE,[string[]]$out,[Text.Encoding]::Unicode) } catch { exit 1 }" >nul 2>&1
goto :eof

:portable_registry_rewrite
rem %1 = pack   : absolute path  -> marker
rem %1 = unpack : marker         -> absolute path
set "PORTABLE_REG_MODE=%~1"
set "PORTABLE_REG_TOKEN=%PORTABLE_REG_MARKER%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; try { $p=[IO.File]::ReadAllBytes($env:PORTABLE_REG_SRC); $e=if($p.Length -ge 2 -and $p[0] -eq 255 -and $p[1] -eq 254){[Text.Encoding]::Unicode}else{[Text.Encoding]::UTF8}; $t=$e.GetString($p).TrimStart([char]0xFEFF); $r=$env:PORTABLE_ROOT.Replace('\','\\'); if($env:PORTABLE_REG_MODE -eq 'pack'){ $t=$t.Replace($r,$env:PORTABLE_REG_TOKEN); $t=$t.Replace($env:PORTABLE_ROOT,$env:PORTABLE_REG_TOKEN) } else { $t=$t.Replace($env:PORTABLE_REG_TOKEN,$r) }; $keep=@(); $skip=$false; $browserPrefixes=@('chromehtml','chromiumhtm','msedgehtm','firefoxurl','firefoxhtml','bravehtml','vivaldihtm','yandexhtml','yandexbrowser','duckduckgohtml','archtml','operastable','operagxstable','operairstable','operacryptostable'); foreach($line in ($t -split '\r?\n')){ $trim=$line.TrimStart(); if($trim.StartsWith('[')){ $skip=($trim -match '(?i)\\Explorer\\FileExts(?:\\|\])' -or $trim -match '(?i)\\Software(?:\\Wow6432Node)?\\(?:Clients\\StartMenuInternet|RegisteredApplications|Microsoft\\Windows\\Shell\\Associations\\UrlAssociations|Microsoft\\Windows\\CurrentVersion\\ApplicationAssociations)(?:\\|\])'); if(-not $skip -and $trim -match '(?i)\\Software(?:\\Wow6432Node)?\\Classes\\([A-Za-z0-9]+)'){ $handler=$matches[1].ToLowerInvariant(); $skip=($handler -in @('http','https','ftp','ftps','file','mailto','tel','callto','sms','news','nntp','feed','webcal','irc','ircs','magnet','microsoft-edge','ms-settings','search-ms')) -or (@($browserPrefixes | Where-Object {$handler.StartsWith($_)}).Count -gt 0) } }; if(-not $skip -and $trim -match '(?i)^\[-?(?:HKEY_CLASSES_ROOT|HKCR)\\([A-Za-z0-9]+)'){ $handler=$matches[1].ToLowerInvariant(); $skip=($handler -in @('http','https','ftp','ftps','file','mailto','tel','callto','sms','news','nntp','feed','webcal','irc','ircs','magnet','microsoft-edge','ms-settings','search-ms')) -or (@($browserPrefixes | Where-Object {$handler.StartsWith($_)}).Count -gt 0) }; if(-not $skip){$keep+=$line} }; $t=[string]::Join([Environment]::NewLine,$keep); if($t.Contains($env:PORTABLE_REG_TOKEN)){ exit 2 }; [IO.File]::WriteAllText($env:PORTABLE_REG_OUT,$t,[Text.Encoding]::Unicode) } catch { exit 1 }" >nul 2>&1
goto :eof
"""


# --- песочница Chromium: только у настоящих Electron-хостов -----------------
#
# ``--no-sandbox`` / ``--disable-gpu-sandbox`` — ключи Chromium. Их понимает
# только сам Chromium-рантайм (Electron, NW.js). Обычная программа, которая
# использует CEF для встроенных браузерных окон (SketchUp, Steam и десятки
# CAD-пакетов), разбирает командную строку по-своему и на чужой ключ отвечает
# окном «SketchUp: Unknown options: no-sandbox, disable-gpu-sandbox,
# disable-features» — программа не запускается вовсе.
#
# Поэтому признак «рядом лежит libcef.dll» больше не считается признаком
# Electron: CEF — это встраиваемая библиотека, а Electron — конкретный
# рантайм, и его выдаёт сам исполняемый файл.

#: Файлы, которые Electron/NW.js кладут рядом с исполняемым файлом.
#: ``chrome_elf.dll`` здесь недостаточно: его содержат и CEF-сборки
#: (SketchUp, Steam), поэтому Electron подтверждается ещё и ``nw.dll``
#: либо ``resources\\app.asar``.
ELECTRON_DIR_MARKERS = frozenset({"nw.dll"})

#: Строки, которые есть в exe настоящего Electron/Chromium-хоста.
ELECTRON_EXE_MARKERS = (b"ELECTRON_RUN_AS_NODE", b"electron.asar")

#: Ключи, отключающие песочницу Chromium внутри портативной папки. Только
#: для Electron: повторный запуск с ними обычной программы ломает её разбор
#: командной строки (см. выше).
ELECTRON_CHROMIUM_FLAGS = (
    "--no-sandbox",
    "--disable-gpu-sandbox",
    "--disable-features=RendererCodeIntegrity",
)

#: Сколько байт exe просматривать в поисках маркеров Electron. Строки лежат
#: в начале файла, но читаем с запасом и останавливаемся на первом совпадении.
_ELECTRON_SCAN_BYTES = 8 * 1024 * 1024

def exe_is_electron_style(path: str) -> bool:
    """True, если САМ exe — Chromium-бинарник Electron/NW.js.

    Проверяется содержимое файла, а не соседние dll: переименованный
    ``electron.exe`` сохраняет строку ``ELECTRON_RUN_AS_NODE``, а
    ``SketchUp.exe`` рядом с ``libcef.dll`` — нет.
    """
    try:
        remaining = _ELECTRON_SCAN_BYTES
        with open(path, "rb") as handle:
            while remaining > 0:
                chunk = handle.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                if any(marker in chunk for marker in ELECTRON_EXE_MARKERS):
                    return True
                remaining -= len(chunk)
    except OSError:
        return False
    return False


# --- VS Code / Cursor: Electron, у которого нет app.asar ----------------------
#
# Cursor, VS Code, VSCodium и их форки — настоящий Electron, но приложение у
# них лежит РАСПАКОВАННЫМ: ``resources\app\package.json``, а app.asar нет.
# Прежняя проверка Electron требовала именно ``app.asar``, поэтому Cursor не
# получал ни ``--no-sandbox``, ни ``ELECTRON_*``, а его профиль оставался в
# ``%APPDATA%\Cursor`` и ``%USERPROFILE%\.cursor``.
#
# Вторая особенность: в ``product.json`` у Cursor стоит ``"target": "user"``,
# а встроенный портативный режим VS Code включается только при отсутствии
# этого поля (проверка ``!("target" in product) && exists(<exe dir>\data)``).
# Поэтому папка ``data`` рядом с Cursor.exe ничего не даёт, и пути профиля
# задаются явно: ``VSCODE_APPDATA``, ``VSCODE_EXTENSIONS``, ``VSCODE_LOGS``,
# ``VSCODE_CLI_DATA_DIR`` плюс ``argv.json`` с ``disable-chromium-sandbox``.

#: Файлы, по которым опознаётся распакованное приложение VS Code-семейства.
VSCODE_APP_PACKAGE = ("resources", "app", "package.json")
VSCODE_APP_PRODUCT = ("resources", "app", "product.json")

#: Имена exe, которые принадлежат VS Code-семейству даже без product.json.
VSCODE_LIKE_EXE_NAMES = frozenset({
    "code.exe", "code - insiders.exe", "cursor.exe", "codium.exe",
    "vscodium.exe", "windsurf.exe", "trae.exe", "kiro.exe",
})

#: Каталог профиля (``~/.vscode``, ``~/.cursor``) для известных сборок.
VSCODE_DATA_FOLDERS = {
    "code.exe": ".vscode",
    "code - insiders.exe": ".vscode-insiders",
    "codium.exe": ".vscodium",
    "vscodium.exe": ".vscodium",
    "cursor.exe": ".cursor",
}

#: Ключ argv.json, без которого Chromium-песочница не запускается из папки
#: портатива (Windows отказывает helper-процессам, и Cursor выходит после
#: нескольких попыток). Ключ понимают и VS Code, и Cursor.
VSCODE_SANDBOX_ARGV_KEY = "disable-chromium-sandbox"


def _read_vscode_product(main_exe: str) -> "Optional[Dict[str, object]]":
    """``resources\\app\\product.json`` рядом с exe или ``None``."""
    path = os.path.join(os.path.dirname(main_exe or ""), *VSCODE_APP_PRODUCT)
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def vscode_product(main_exe: str) -> "Optional[Dict[str, str]]":
    """Описание VS Code-подобного приложения (Cursor, Code, VSCodium…).

    Возвращает ``None`` для всех остальных программ. Ключи результата:

    ``name``         каталог профиля в ``%APPDATA%`` (``Cursor``, ``Code``);
    ``data_folder``  каталог расширений/CLI в профиле (``.cursor``);
    ``target``       поле ``target`` из product.json (у Cursor — ``user``,
                     именно оно отключает встроенный portable-режим);
    ``product``      путь к product.json (пусто, если файла нет).

    Опознание идёт по product.json (он есть только у этого семейства), а для
    известных имён exe — ещё и по имени: усечённая сборка без product.json
    всё равно должна получить свои переменные профиля.
    """
    name = os.path.basename(main_exe or "").casefold()
    product = _read_vscode_product(main_exe)
    if product is None and name not in VSCODE_LIKE_EXE_NAMES:
        return None

    folder = str((product or {}).get("dataFolderName") or "").strip()
    if not folder:
        folder = VSCODE_DATA_FOLDERS.get(name, "")
    if not folder:
        stem = os.path.splitext(os.path.basename(main_exe or ""))[0]
        folder = "." + (stem or "vscode").casefold()
    profile = str((product or {}).get("nameShort")
                  or (product or {}).get("nameLong") or "").strip()
    if not profile:
        profile = os.path.splitext(os.path.basename(main_exe or ""))[0] or "Code"
    return {
        "name": profile,
        "data_folder": folder,
        "target": str((product or {}).get("target") or ""),
        "product": os.path.join(os.path.dirname(main_exe or ""),
                                *VSCODE_APP_PRODUCT) if product else "",
    }


def is_vscode_like_app(main_exe: str) -> bool:
    """True для Cursor/VS Code/VSCodium и их форков."""
    return vscode_product(main_exe) is not None


def vscode_portable_env(info: "Dict[str, str]",
                        data_dir_name: str = "PortableData") -> "Dict[str, str]":
    """Переменные профиля VS Code-семейства, привязанные к портативу.

    Значения относительны корня: ``%PORTABLE_ROOT%`` раскрывает и ``Launch.bat``
    (через cmd), и ``LaunchPortable.exe`` (через ``_prepare_environment``).
    Абсолютного пути здесь нет, поэтому перенос папки на другой диск ничего не
    ломает — в отличие от ``--user-data-dir``, который пришлось бы
    переписывать после каждого переезда.
    """
    data = "%PORTABLE_ROOT%\\" + (data_dir_name or "PortableData")
    folder = (info.get("data_folder") or ".vscode").replace("/", "\\")
    return {
        "VSCODE_APPDATA": data + "\\AppData\\Roaming",
        "VSCODE_EXTENSIONS": data + "\\User\\" + folder + "\\extensions",
        "VSCODE_LOGS": data + "\\Logs",
        "VSCODE_CLI_DATA_DIR": data + "\\User\\" + folder + "\\cli",
    }


def _merge_json_file(path, add: "Dict[str, object]") -> bool:
    """Дописывает ключи в JSON-файл, сохраняя всё, что уже есть.

    ``True`` — файл создан или изменён. Испорченный JSON не перезаписывается:
    чужие настройки дороже профилактики.
    """
    existing: Dict[str, object] = {}
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as handle:
                data = json.load(handle)
            existing = data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return False
    changed = False
    for key, value in add.items():
        if existing.get(key) != value:
            existing[key] = value
            changed = True
    if not changed:
        return False
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(existing, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        return True
    except OSError:
        return False


def prepare_vscode_profile(folder: str, main_exe_rel: str,
                           data_dir_name: str = "PortableData",
                           disable_updates: bool = True) -> "List[str]":
    """Готовит профиль VS Code-подобной программы внутри портатива.

    Что делает (всё — только внутри портативной папки):

    * ``PortableData\\User\\<data_folder>\\argv.json`` — добавляет
      ``disable-chromium-sandbox``. Это ровно тот файл, который Cursor читает
      при старте, поэтому песочница не пытается запуститься из папки
      портатива и после перезапуска, инициированного самим приложением;
    * ``PortableData\\AppData\\Roaming\\<name>\\User\\settings.json`` — если
      файла ещё нет, выключает самопроверку обновлений (``update.mode:
      none``). Апдейтер Cursor на Windows известен тем, что удаляет прежнюю
      версию до установки новой; внутри портатива обновления ставит
      Portablizer (``UpdatePortable.cmd``), поэтому родной апдейтер лучше
      выключить.

    Возвращает строки для журнала сборки; ничего не делает для остальных
    программ.
    """
    main_abs = os.path.join(folder, main_exe_rel.replace("\\", os.sep)
                            .replace("/", os.sep))
    info = vscode_product(main_abs)
    if info is None:
        return []
    data = os.path.join(folder, data_dir_name or "PortableData")
    notes: List[str] = []
    argv = os.path.join(data, "User", info["data_folder"], "argv.json")
    if _merge_json_file(argv, {VSCODE_SANDBOX_ARGV_KEY: True}):
        notes.append(
            f"{info['name']}: в argv.json включён disable-chromium-sandbox — "
            "без этого Chromium-песочница не запускается из папки портатива")
    if disable_updates:
        settings = os.path.join(data, "AppData", "Roaming", info["name"],
                                "User", "settings.json")
        if not os.path.isfile(settings):
            if _merge_json_file(settings, {"update.mode": "none"}):
                notes.append(
                    f"{info['name']}: обновления самой программы выключены "
                    "(update.mode=none) — портатив обновляется через "
                    "UpdatePortable.cmd")
    return notes


# --- JetBrains IDE (PyCharm, IntelliJ IDEA, WebStorm, CLion, GoLand, …) ------

JETBRAINS_ENV_PREFIX_BY_STEM: "Dict[str, str]" = {
    "pycharm": "PYCHARM",
    "idea": "IDEA",
    "webstorm": "WEBSTORM",
    "webide": "WEBIDE",
    "clion": "CLION",
    "goland": "GOLAND",
    "phpstorm": "PHPSTORM",
    "rider": "RIDER",
    "rubymine": "RUBYMINE",
    "datagrip": "DATAGRIP",
    "dataspell": "DATASPELL",
    "rustrover": "RUSTROVER",
    "aqua": "AQUA",
    "studio": "STUDIO",
    "devecostudio": "DEVECOSTUDIO",
    "mps": "MPS",
    "gateway": "GATEWAY",
    "jetbrains_client": "JETBRAINS_CLIENT",
    "jetbrainsclient": "JETBRAINS_CLIENT",
}

JETBRAINS_ENV_PREFIX_BY_CODE: "Dict[str, str]" = {
    "py": "PYCHARM", "pc": "PYCHARM", "pe": "PYCHARM", "ds": "DATASPELL",
    "iu": "IDEA", "ic": "IDEA", "ie": "IDEA",
    "ws": "WEBSTORM", "cl": "CLION", "go": "GOLAND", "ps": "PHPSTORM",
    "rd": "RIDER", "rm": "RUBYMINE", "db": "DATAGRIP", "rr": "RUSTROVER",
    "qa": "AQUA", "ai": "STUDIO", "mps": "MPS", "gw": "GATEWAY",
    "jbc": "JETBRAINS_CLIENT",
}

_JAVAAGENT_LINE_RE = re.compile(
    r"^(\s*-javaagent:)(.+?\.jar)(=\S*|\s*)$", re.IGNORECASE
)
_VMOPT_DPROP_PATH_RE = re.compile(
    r"^(\s*-D[A-Za-z0-9_.-]+=)([A-Za-z]:[\\/].+?)\s*$"
)


def jetbrains_product(main_exe: str) -> "Optional[Dict[str, str]]":
    """Описание IDE семейства JetBrains (PyCharm, IDEA, WebStorm, CLion и др.).

    Возвращает ``None`` для остальных программ. Поля словаря:
      * ``name`` — человекочитаемое имя (``PyCharm``);
      * ``data_dir`` — имя папки в ``JetBrains`` (``PyCharm2025.2``);
      * ``env_prefix`` — префикс ``XPlatLauncher`` (``PYCHARM``, ``IDEA``);
      * ``stem`` — базовое имя запускатора без ``64`` (``pycharm``);
      * ``ide_home`` — корень установки IDE (родитель ``bin``);
      * ``vmoptions_rel`` — путь штатного ``.vmoptions`` относительно ``ide_home``.
    """
    if not main_exe:
        return None
    exe_name = os.path.basename(main_exe)
    raw_stem = os.path.splitext(exe_name)[0].casefold()
    stem = raw_stem[:-2] if raw_stem.endswith("64") and len(raw_stem) > 2 else raw_stem
    bin_dir = os.path.dirname(os.path.abspath(main_exe))
    if os.path.basename(bin_dir).casefold() != "bin":
        return None
    ide_home = os.path.dirname(bin_dir)
    info_path = os.path.join(ide_home, "product-info.json")
    product: Optional[Dict[str, object]] = None
    if os.path.isfile(info_path):
        try:
            with open(info_path, "r", encoding="utf-8-sig") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                product = loaded
        except (OSError, ValueError):
            product = None

    if product is None:
        if stem not in JETBRAINS_ENV_PREFIX_BY_STEM:
            return None
        home_base = os.path.basename(ide_home)
        has_marker = (
            os.path.isfile(main_exe + ".vmoptions")
            or os.path.isfile(os.path.join(bin_dir, "idea.properties"))
            or home_base.casefold().startswith(stem)
        )
        if not has_marker:
            return None
        data_dir = home_base if home_base.casefold().startswith(stem) else ""
        return {
            "name": stem.capitalize(),
            "data_dir": data_dir,
            "env_prefix": JETBRAINS_ENV_PREFIX_BY_STEM[stem],
            "stem": stem,
            "ide_home": ide_home,
            "vmoptions_rel": f"bin/{exe_name}.vmoptions",
        }

    code = str(product.get("productCode") or "").strip().casefold()
    env_prefix = ""
    vmoptions_rel = f"bin/{exe_name}.vmoptions"
    launch_list = product.get("launch")
    if isinstance(launch_list, list):
        for entry in launch_list:
            if not isinstance(entry, dict):
                continue
            vm_rel = str(entry.get("vmOptionsFilePath") or "").strip()
            if vm_rel:
                vmoptions_rel = vm_rel.replace("\\", "/")
            eb = str(entry.get("envVarBaseName") or "").strip()
            if eb:
                env_prefix = eb.upper()
            break
    if not env_prefix:
        env_prefix = str(product.get("envVarBaseName") or "").strip().upper()
    if not env_prefix:
        env_prefix = (
            JETBRAINS_ENV_PREFIX_BY_STEM.get(stem)
            or JETBRAINS_ENV_PREFIX_BY_CODE.get(code)
            or ""
        )
    if not env_prefix:
        return None
    name = str(product.get("name") or stem.capitalize()).strip()
    data_dir = str(product.get("dataDirectoryName") or "").strip()
    return {
        "name": name,
        "data_dir": data_dir,
        "env_prefix": env_prefix,
        "stem": stem,
        "ide_home": ide_home,
        "vmoptions_rel": vmoptions_rel,
    }


def _resolve_portable_jar_path(
    jar_candidate: str,
    portable_dir: str,
    vmopt_dir: str,
    extra_roots: Sequence[str],
    jar_index_cache: "List[Optional[List[str]]]",
) -> Optional[str]:
    """Подбирает актуальный путь к ``.jar`` внутри ``portable_dir``."""
    from . import relpaths as _rp

    port_abs = os.path.abspath(portable_dir)
    norm_cand = jar_candidate.strip().strip('"').replace("/", os.sep)
    if _rp.is_within(norm_cand, port_abs) and os.path.isfile(norm_cand):
        return None  # уже указывает на живой файл внутри текущего корня

    # 1. Явно известные прежние/перенесённые корни.
    for old_root in extra_roots or ():
        old_norm = _rp.normalize_root(str(old_root or ""))
        if old_norm and _rp.is_within(norm_cand, old_norm):
            rel = _rp.relativize(norm_cand, old_norm)
            for cand in (
                os.path.join(port_abs, rel),
                os.path.join(port_abs, "App", rel),
            ):
                if os.path.isfile(cand):
                    return cand

    # 2. Суффиксы пути после \App\ или \PortableData\ и хвосты сегментов.
    parts = [p for p in re.split(r"[\\/]+", norm_cand) if p and ":" not in p]
    for idx, seg in enumerate(parts):
        low = seg.casefold()
        if low in ("app", "portabledata"):
            cand = os.path.join(port_abs, *parts[idx:])
            if os.path.isfile(cand):
                return cand
    for k in range(len(parts), 0, -1):
        tail = parts[-k:]
        for base in (port_abs, os.path.join(port_abs, "App")):
            cand = os.path.join(base, *tail)
            if os.path.isfile(cand):
                return cand

    # 3. Однозначный поиск .jar с тем же именем внутри портатива.
    target_name = os.path.basename(norm_cand).casefold()
    if not target_name.endswith(".jar"):
        return None
    if jar_index_cache[0] is None:
        found_jars: List[str] = []
        for cur, dirs, files in os.walk(port_abs):
            dirs[:] = [
                d for d in dirs
                if d.casefold() not in _rp.SKIP_DIRS and not d.startswith("$")
            ]
            for fn in files:
                if fn.casefold().endswith(".jar"):
                    found_jars.append(os.path.join(cur, fn))
        jar_index_cache[0] = found_jars

    matches = [
        p for p in (jar_index_cache[0] or [])
        if os.path.basename(p).casefold() == target_name
    ]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1 and vmopt_dir:
        vmopt_abs = os.path.abspath(vmopt_dir)
        matches.sort(
            key=lambda p: (
                0 if os.path.commonpath([p, vmopt_abs]) == os.path.dirname(vmopt_abs)
                else 1,
                len(p),
            )
        )
        return matches[0]
    return None


def heal_portable_vmoptions(
    portable_dir: str,
    extra_roots: Sequence[str] = (),
) -> "List[str]":
    """Чинит пути ``-javaagent:`` и ``-D...=`` во всех ``*.vmoptions`` портатива."""
    from . import relpaths as _rp

    if not portable_dir or not os.path.isdir(portable_dir):
        return []
    port_abs = os.path.abspath(portable_dir)
    jar_index_cache: List[Optional[List[str]]] = [None]
    healed: List[str] = []

    for cur, dirs, files in os.walk(port_abs):
        dirs[:] = [
            d for d in dirs
            if d.casefold() not in _rp.SKIP_DIRS and not d.startswith("$")
        ]
        for fn in sorted(files):
            if not fn.casefold().endswith(".vmoptions"):
                continue
            vmopt_path = os.path.join(cur, fn)
            if os.path.islink(vmopt_path):
                continue
            loaded = _rp.read_text(vmopt_path)
            if loaded is None:
                continue
            text, encoding = loaded
            lines = text.splitlines(keepends=True)
            changed = False
            new_lines: List[str] = []
            for line in lines:
                stripped_nl = line.rstrip("\r\n")
                ending = line[len(stripped_nl):]
                if stripped_nl.lstrip().startswith("#"):
                    new_lines.append(line)
                    continue
                m_agent = _JAVAAGENT_LINE_RE.match(stripped_nl)
                if m_agent:
                    prefix, jar_raw, suffix = (
                        m_agent.group(1), m_agent.group(2), m_agent.group(3)
                    )
                    resolved = _resolve_portable_jar_path(
                        jar_raw, port_abs, cur, extra_roots, jar_index_cache
                    )
                    if resolved:
                        use_slash = "/" in jar_raw and "\\" not in jar_raw
                        formatted = (
                            resolved.replace("\\", "/") if use_slash else resolved
                        )
                        new_line = f"{prefix}{formatted}{suffix}{ending}"
                        if new_line != line:
                            line = new_line
                            changed = True
                    new_lines.append(line)
                    continue

                m_prop = _VMOPT_DPROP_PATH_RE.match(stripped_nl)
                if m_prop:
                    prop_prefix, prop_val = m_prop.group(1), m_prop.group(2)
                    norm_val = prop_val.strip().replace("/", os.sep)
                    if not (_rp.is_within(norm_val, port_abs) and os.path.exists(norm_val)):
                        parts = [
                            p for p in re.split(r"[\\/]+", norm_val)
                            if p and ":" not in p
                        ]
                        for idx, seg in enumerate(parts):
                            if seg.casefold() in ("app", "portabledata"):
                                cand = os.path.join(port_abs, *parts[idx:])
                                if os.path.exists(cand):
                                    use_slash = "/" in prop_val and "\\" not in prop_val
                                    formatted = (
                                        cand.replace("\\", "/") if use_slash else cand
                                    )
                                    line = f"{prop_prefix}{formatted}{ending}"
                                    changed = True
                                break
                new_lines.append(line)

            if changed:
                updated = "".join(new_lines)
                if _rp.write_text(vmopt_path, updated, encoding):
                    healed.append(os.path.relpath(vmopt_path, port_abs))
    return healed


def jetbrains_portable_env(
    folder: str,
    info: "Dict[str, str]",
    data_dir_name: str = "PortableData",
) -> "Dict[str, str]":
    """Переменные окружения JetBrains IDE, если ``-javaagent:`` лежит в отдельном vmoptions."""
    from . import relpaths as _rp

    del data_dir_name
    env_prefix = str(info.get("env_prefix") or "").strip().upper()
    if not env_prefix or not folder or not os.path.isdir(folder):
        return {}

    ide_home = str(info.get("ide_home") or "")
    vmoptions_rel = str(info.get("vmoptions_rel") or "").replace("/", os.sep)
    stock_vmopt = os.path.join(ide_home, vmoptions_rel) if ide_home and vmoptions_rel else ""

    def _has_javaagent(path: str) -> bool:
        if not path or not os.path.isfile(path):
            return False
        loaded = _rp.read_text(path)
        if loaded is None:
            return False
        return any(
            not ln.lstrip().startswith("#") and "-javaagent:" in ln.casefold()
            for ln in loaded[0].splitlines()
        )

    # Если -javaagent: уже вписан прямо в bin/<ide>64.exe.vmoptions, переменная
    # *_VM_OPTIONS не требуется (починка путей обновит сам файл на месте).
    if _has_javaagent(stock_vmopt):
        return {}

    stem = str(info.get("stem") or "").casefold()
    port_abs = os.path.abspath(folder)
    candidates: List[Tuple[int, str]] = []
    for cur, dirs, files in os.walk(port_abs):
        dirs[:] = [
            d for d in dirs
            if d.casefold() not in _rp.SKIP_DIRS and not d.startswith("$")
        ]
        # Пользовательский Roaming\JetBrains\<DataDir>\<ide>64.exe.vmoptions
        # дополняет bin\*.vmoptions автоматически; задавать им *_VM_OPTIONS
        # нельзя, если там нет полного набора --add-opens.
        rel_cur = os.path.relpath(cur, port_abs).replace("\\", "/").casefold()
        for fn in sorted(files):
            low = fn.casefold()
            if not low.endswith(".vmoptions"):
                continue
            full = os.path.join(cur, fn)
            if stock_vmopt and os.path.normcase(full) == os.path.normcase(stock_vmopt):
                continue
            if not _has_javaagent(full):
                continue
            loaded = _rp.read_text(full)
            body = loaded[0] if loaded else ""
            is_standalone = (
                "--add-opens" in body
                or "vmoptions/" in rel_cur
                or "netfilter" in rel_cur
                or "jetbra" in rel_cur
            )
            if "appdata/roaming/jetbrains" in rel_cur and not is_standalone:
                continue
            score = 0
            if stem and (low == f"{stem}.vmoptions" or low.startswith(stem)):
                score -= 10
            if "vmoptions" in rel_cur or "netfilter" in rel_cur or "jetbra" in rel_cur:
                score -= 5
            candidates.append((score, full))

    if not candidates:
        return {}
    candidates.sort(key=lambda item: (item[0], len(item[1])))
    chosen_rel = os.path.relpath(candidates[0][1], port_abs).replace("/", "\\")
    return {f"{env_prefix}_VM_OPTIONS": f"%PORTABLE_ROOT%\\{chosen_rel}"}


def sync_jetbrains_roaming_dirs(
    folder: str,
    data_dir: str,
    data_dir_name: str = "PortableData",
) -> "List[str]":
    """Синхронизирует недостающие ключи/настройки между двумя ветками Roaming.

    Часть скриптов установщика пишет в ``%APPDATA%\\JetBrains\\<ver>``
    (``PortableData\\AppData\\Roaming``), а ``SHGetKnownFolderPath`` в Windows
    разрешает ``FOLDERID_RoamingAppData`` через ``%USERPROFILE%\\AppData\\Roaming``
    (``PortableData\\User\\AppData\\Roaming``). Копирование недостающих файлов в
    обе стороны гарантирует, что ``*.key`` и ``*.vmoptions`` видны всегда.
    """
    import shutil as _shutil

    if not folder or not data_dir:
        return []
    data_root = os.path.join(folder, data_dir_name or "PortableData")
    roaming_a = os.path.join(data_root, "AppData", "Roaming", "JetBrains", data_dir)
    roaming_b = os.path.join(
        data_root, "User", "AppData", "Roaming", "JetBrains", data_dir
    )
    dir_a = os.path.isdir(roaming_a)
    dir_b = os.path.isdir(roaming_b)
    if not dir_a and not dir_b:
        return []

    copied: List[str] = []
    pairs = []
    if dir_a:
        pairs.append((roaming_a, roaming_b))
    if dir_b:
        pairs.append((roaming_b, roaming_a))
    for src_root, dst_root in pairs:
        for cur, _dirs, files in os.walk(src_root):
            rel = os.path.relpath(cur, src_root)
            target_dir = dst_root if rel == "." else os.path.join(dst_root, rel)
            for fn in files:
                if fn == ".lock":
                    continue
                src_file = os.path.join(cur, fn)
                dst_file = os.path.join(target_dir, fn)
                if not os.path.exists(dst_file):
                    try:
                        os.makedirs(target_dir, exist_ok=True)
                        _shutil.copy2(src_file, dst_file)
                        copied.append(os.path.relpath(dst_file, folder))
                    except OSError:
                        continue
    return copied


def prepare_jetbrains_portable(
    folder: str,
    main_exe_rel: str,
    data_dir_name: str = "PortableData",
    extra_roots: Sequence[str] = (),
) -> "Tuple[Dict[str, str], List[str]]":
    """Готовит JetBrains IDE к переносу между любыми папками, дисками и ПК."""
    notes: List[str] = []
    healed = heal_portable_vmoptions(folder, extra_roots=extra_roots)
    if healed:
        notes.append(
            "Обновлены пути агента в .vmoptions: " + ", ".join(healed[:5])
        )
    main_abs = os.path.join(
        folder, main_exe_rel.replace("\\", os.sep).replace("/", os.sep)
    )
    info = jetbrains_product(main_abs)
    if info is None:
        return {}, notes
    if info.get("data_dir"):
        synced = sync_jetbrains_roaming_dirs(
            folder, info["data_dir"], data_dir_name
        )
        if synced:
            notes.append(
                f"{info['name']}: синхронизированы файлы профиля JetBrains "
                f"({len(synced)} шт.)"
            )
    env_vars = jetbrains_portable_env(folder, info, data_dir_name)
    for k, v in env_vars.items():
        notes.append(f"{info['name']}: {k}={v}")
    return env_vars, notes


def is_electron_app(main_exe: str) -> bool:
    """True для настоящего Electron/NW.js-хоста.

    Условия намеренно узкие, потому что цена ложного срабатывания — окно
    «Unknown options» вместо запуска программы:

    * имя ``electron.exe`` / ``nw.exe``;
    * распакованный app-каталог VS Code/Cursor (``resources\\app``);
    * в самом exe есть маркер Electron (переименованный exe приложения);
    * рядом лежит ``chrome_elf.dll``/``nw.dll`` и exe достаточно крупный,
      чтобы быть Chromium-хостом.

    ``libcef.dll`` сюда не входит: его содержат обычные CEF-программы
    (SketchUp), которые Chromium-ключи не понимают.
    """
    name = os.path.basename(main_exe or "").casefold()
    if name in ("electron.exe", "nw.exe"):
        return True
    if vscode_product(main_exe) is not None:
        return True
    if exe_is_electron_style(main_exe):
        return True
    directory = os.path.dirname(main_exe or "")
    try:
        names = {item.name.casefold() for item in os.scandir(directory)
                 if item.is_file()}
    except OSError:
        return False
    if "nw.dll" in names:
        return True
    # app.asar бывает только у Electron. Одного chrome_elf.dll мало:
    # CEF-программы (SketchUp) кладут его рядом со своим exe и разбирают
    # командную строку сами — Chromium-ключи для них фатальны.
    if "chrome_elf.dll" not in names:
        return False
    return os.path.isfile(os.path.join(directory, "resources", "app.asar"))


def render_bat(cfg: LauncherConfig) -> str:
    title = ascii_display(cfg.app_name)
    data_dir = _bat_set_value(cfg.data_dir_name)
    if not is_ascii_safe(data_dir):
        data_dir = "PortableData"
    args = _bat_args(cfg.target_args)

    # Дополнительные аргументы --launcher и --config
    launcher_rel = _win_rel(cfg.launcher_target_rel) if cfg.launcher_target_rel else ""
    config_rel = _win_rel(cfg.config_target_rel) if cfg.config_target_rel else ""

    if launcher_rel and is_ascii_safe(launcher_rel):
        launcher_arg_block = (
            'if /i "%~1" == "--launcher" (\n'
            f'  set "PORTABLE_CUSTOM_TARGET={_bat_set_value(launcher_rel)}"\n'
            '  set "PORTABLE_MACHINE_REGISTRY=1"\n'
            '  shift\n'
            '  goto portable_parse\n'
            ')'
        )
    else:
        launcher_arg_block = "rem (no standalone launcher detected)"

    if config_rel and is_ascii_safe(config_rel):
        config_arg_block = (
            'if /i "%~1" == "--config" (\n'
            f'  set "PORTABLE_CUSTOM_TARGET={_bat_set_value(config_rel)}"\n'
            '  set "PORTABLE_MACHINE_REGISTRY=1"\n'
            '  shift\n'
            '  goto portable_parse\n'
            ')\n'
            'if /i "%~1" == "--settings" (\n'
            f'  set "PORTABLE_CUSTOM_TARGET={_bat_set_value(config_rel)}"\n'
            '  set "PORTABLE_MACHINE_REGISTRY=1"\n'
            '  shift\n'
            '  goto portable_parse\n'
            ')'
        )
    else:
        config_arg_block = "rem (no standalone configuration tool detected)"

    # Интерактивное меню и список целей
    all_targets = list(cfg.targets)
    if not all_targets and cfg.target_exe_rel:
        all_targets = [TargetInfo(name=title, rel_path=cfg.target_exe_rel, role="main")]

    menu_lines: List[str] = [
        "echo ===========================================================================",
        f"echo  {_bat_echo(title)} (portable) - Launcher Menu",
        "echo ===========================================================================",
    ]
    list_lines: List[str] = []
    choice_branches: List[str] = []

    for index, target in enumerate(all_targets, start=1):
        target_name = ascii_display(target.name, fallback="target")
        raw_rel = _win_rel(target.rel_path)
        target_rel_safe = raw_rel if is_ascii_safe(raw_rel) else _wildcard_mask(raw_rel)
        role_tag = f"[{target.role.upper()}]" if target.role != "main" else "[MAIN]"
        menu_lines.append(f"echo   [{index}] {role_tag} {target_name} ({_bat_echo(target_rel_safe)})")
        list_lines.append(f"echo   * {role_tag} {target_name}: {_bat_echo(target_rel_safe)}")
        choice_branches += [
            f'if "%PORTABLE_CHOICE%" == "{index}" (',
            f'  set "PORTABLE_CUSTOM_TARGET={_bat_set_value(target_rel_safe)}"',
        ]
        if target.role != "main":
            choice_branches.append('  set "PORTABLE_MACHINE_REGISTRY=1"')
        choice_branches += [
            '  goto portable_menu_apply',
            ')',
        ]

    menu_lines.append("echo   [0] Exit")
    menu_lines.append("echo ===========================================================================")
    menu_lines.append('set "PORTABLE_CHOICE=1"')
    menu_lines.append(f'set /p "PORTABLE_CHOICE=Select program [0-{len(all_targets)}]: "')
    menu_lines.append('if "%PORTABLE_CHOICE%" == "0" (\n  endlocal\n  exit /b 0\n)')
    menu_lines.extend(choice_branches)
    menu_lines.append("echo Invalid choice. Starting default program...")
    menu_lines.append(":portable_menu_apply")
    menu_lines.append("if defined PORTABLE_CUSTOM_TARGET (")
    menu_lines.append('  if exist "%PORTABLE_ROOT%\\%PORTABLE_CUSTOM_TARGET%" (')
    menu_lines.append('    set "PORTABLE_TARGET=%PORTABLE_ROOT%\\%PORTABLE_CUSTOM_TARGET%"')
    menu_lines.append('  ) else if exist "%PORTABLE_CUSTOM_TARGET%" (')
    menu_lines.append('    set "PORTABLE_TARGET=%PORTABLE_CUSTOM_TARGET%"')
    menu_lines.append('  ) else if exist "%PORTABLE_ROOT%\\App\\%PORTABLE_CUSTOM_TARGET%" (')
    menu_lines.append('    set "PORTABLE_TARGET=%PORTABLE_ROOT%\\App\\%PORTABLE_CUSTOM_TARGET%"')
    menu_lines.append("  )")
    menu_lines.append(")")
    menu_lines.append("goto portable_target_ready")

    safe_main_rel = _win_rel(cfg.target_exe_rel)
    if not is_ascii_safe(safe_main_rel):
        safe_main_rel = _wildcard_mask(safe_main_rel)

    menu_block = "\n".join(menu_lines) if len(all_targets) >= 2 else "goto portable_target_ready"
    list_items = "\n".join(list_lines) if list_lines else f"echo   * [MAIN] {title}: {_bat_echo(safe_main_rel)}"

    netstack_setup, netstack_teardown = _netstack_impls(cfg)
    text = _BAT_TEMPLATE.format(
        title=_bat_echo(title),
        version=_bat_echo(__version__),
        data_dir_name=data_dir,
        path_lines=_path_lines(cfg),
        env_lines=_env_lines(cfg),
        target_lines=_target_lines(cfg),
        target_args=(args + " ") if args else "",
        registry_load=_registry_load_block(cfg),
        registry_save=_registry_save_block(cfg),
        registry_helpers=_REGISTRY_HELPERS if cfg.apply_registry else "",
        root_token=ROOT_TOKEN,
        launcher_arg_block=launcher_arg_block,
        config_arg_block=config_arg_block,
        menu_block=menu_block,
        list_items=list_items,
        machine_elevation=_machine_elevation_block(cfg),
        saves_import=_saves_block(cfg, "in"),
        saves_export=_saves_block(cfg, "out"),
        documents_load=_documents_load_block(cfg),
        documents_restore=_documents_restore_block(cfg),
        runtime_check=_runtime_check_block(cfg),
        netstack_setup=netstack_setup,
        netstack_teardown=netstack_teardown,
        redist_dir=REDIST_DIR_NAME,
        redist_script=REDIST_SCRIPT_NAME,
        exe_launcher=EXE_LAUNCHER_NAME,
        idle_grace=int(max(1, round(cfg.shutdown_idle_grace))),
        kill_leftovers="1" if cfg.shutdown_kill_leftovers else "0",
        data_dir=data_dir,
    )
    return ensure_ascii_bat(text)


# --- VBS-обёртка (запуск без окна консоли) ------------------------------------

_VBS_TEMPLATE = """' Starts Launch.bat without showing a console window.
' Pure ASCII on purpose, see Launch.bat for the reason.
Option Explicit
Dim shell, fso, root, args, i, line
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
root = fso.GetParentFolderName(WScript.ScriptFullName)
args = ""
For i = 0 To WScript.Arguments.Count - 1
    args = args & " " & Chr(34) & WScript.Arguments(i) & Chr(34)
Next
If fso.FileExists(root & "\\App\\LaunchPortable.exe") Then
    line = Chr(34) & root & "\\App\\LaunchPortable.exe" & Chr(34) & args
Else
    line = Chr(34) & root & "\\Launch.bat" & Chr(34) & " --nopause" & args
End If
shell.Run line, 0, False
"""


def render_vbs() -> str:
    return ensure_ascii_bat(_VBS_TEMPLATE)


def config_from_dict(data: Dict[str, object]) -> LauncherConfig:
    """Восстанавливает ``LauncherConfig`` из готового ``launcher_config.json``.

    Нужно для обслуживания уже собранного портатива: чтобы перевыпустить его
    лончер новой версией, надо знать, чем он был собран. Разбор намеренно
    терпимый — конфиг мог быть создан прежней версией Portablizer, в которой
    части полей ещё не существовало (например, секции ``shutdown``).
    """
    def text(key: str, default: str = "") -> str:
        value = data.get(key, default)
        return value if isinstance(value, str) else default

    def items(key: str) -> List[str]:
        value = data.get(key)
        return [str(v) for v in value] if isinstance(value, list) else []

    def mapping(key: str) -> Dict[str, str]:
        value = data.get(key)
        if not isinstance(value, dict):
            return {}
        return {str(k): str(v) for k, v in value.items()}

    registry = data.get("registry")
    registry = registry if isinstance(registry, dict) else {}
    shutdown = data.get("shutdown")
    shutdown = shutdown if isinstance(shutdown, dict) else {}

    def number(key: str, default: float) -> float:
        try:
            return float(shutdown.get(key, default))
        except (TypeError, ValueError):
            return default

    try:
        prelaunch_budget = max(0.0, float(data.get("prelaunch_budget_seconds",
                                                   2.5)))
    except (TypeError, ValueError):
        prelaunch_budget = 2.5

    targets: List[TargetInfo] = []
    raw_targets = data.get("targets")
    if isinstance(raw_targets, list):
        for item in raw_targets:
            if not isinstance(item, dict):
                continue
            targets.append(TargetInfo(
                name=str(item.get("name", "")),
                rel_path=str(item.get("rel_path", "")),
                role=str(item.get("role", "main")),
                description=str(item.get("description", "")),
                bat_name=str(item.get("bat_name", "")),
                vbs_name=str(item.get("vbs_name", "")),
            ))

    def dict_list(key: str) -> List[Dict[str, str]]:
        value = data.get(key)
        if not isinstance(value, list):
            return []
        return [{str(k): str(v) for k, v in item.items()}
                for item in value if isinstance(item, dict)]

    # Секция host_cleanup: перевыпуск лончера («Обновить лончер») не должен
    # терять ни выключатель уборки, ни ключи, замеченные при сборке.
    host_cleanup = data.get("host_cleanup")
    if not isinstance(host_cleanup, dict):
        host_cleanup = {}
    cleanup_records: List[Dict[str, str]] = []
    for item in host_cleanup.get("records") or []:
        if not isinstance(item, dict) or not item.get("path"):
            continue
        cleanup_records.append({
            "hive": str(item.get("hive", "")),
            "path": str(item.get("path", "")),
            "display": str(item.get("display", "")),
        })

    return LauncherConfig(
        app_name=text("app_name", "Portable"),
        target_exe_rel=text("target_exe_rel"),
        target_args=items("target_args"),
        data_dir_name=text("data_dir_name", "PortableData"),
        apply_registry=bool(registry.get("enabled", False)),
        reg_file_name=str(registry.get("file", "portable.reg")),
        machine_reg_file_name=str(
            registry.get("machine_file", "portable_machine.reg")),
        registry_keys=[str(k) for k in registry.get("keys", [])
                       if isinstance(registry.get("keys", []), list)],
        registry_created_keys=[
            str(k) for k in registry.get("created_keys", [])
            if isinstance(registry.get("created_keys", []), list)],
        registry_has_root_token=bool(registry.get("root_token")),
        extra_env=mapping("extra_env"),
        path_prepend=items("path_prepend"),
        redirect_known_folders=bool(data.get("redirect_known_folders", False)),
        shared_saves=(data.get("shared_saves")
                      if isinstance(data.get("shared_saves"), dict) else {}),
        update=(dict(data["update"])
                if isinstance(data.get("update"), dict) else {}),
        service_ports=(dict(data["service_ports"])
                       if isinstance(data.get("service_ports"), dict) else {}),
        browser_login=(dict(data["browser_login"])
                       if isinstance(data.get("browser_login"), dict) else {}),
        netstack=(dict(data["netstack"])
                  if isinstance(data.get("netstack"), dict) else {}),
        targets=targets,
        launcher_target_rel=text("launcher_target_rel"),
        config_target_rel=text("config_target_rel"),
        launcher_aliases=mapping("launcher_aliases"),
        runtime_requirements=dict_list("runtime_requirements"),
        runtime_installers=dict_list("runtime_installers"),
        shutdown_spawn_grace=number("spawn_grace", 6.0),
        shutdown_idle_grace=number("idle_grace", 20.0),
        shutdown_close_grace=number("close_grace", 5.0),
        shutdown_max_wait=number("max_wait", 86400.0),
        shutdown_kill_leftovers=bool(shutdown.get("kill_leftovers", True)),
        shutdown_deep_check=shutdown.get("deep_check", True) is not False,
        shutdown_handle_budget=number("handle_budget", 8.0),
        shutdown_purge_temp=shutdown.get("purge_temp", True) is not False,
        hide_installed_entry=(
            host_cleanup.get("hide_installed_entry", True) is not False),
        remove_orphan_entries=(
            host_cleanup.get("remove_orphan_entries", True) is not False),
        host_cleanup_records=cleanup_records,
        prelaunch_budget_seconds=prelaunch_budget,
        language=text("language"),
        # Секция относительных путей переносится как есть: без неё
        # перевыпущенный лончер забыл бы, что папку можно переносить.
        relative_paths=(dict(data["relative_paths"])
                        if isinstance(data.get("relative_paths"), dict)
                        else {}),
    )


# --- StopPortable.cmd (освобождение папки) ------------------------------------

#: Имя аварийного «отпускателя» папки в корне портатива.
STOP_SCRIPT_NAME = "StopPortable.cmd"

_STOP_PS_FALLBACK = (
    "powershell -NoProfile -ExecutionPolicy Bypass -Command \""
    "$r=$env:PORTABLE_ROOT.TrimEnd('\\')+'\\'; "
    "function Running(){{ $a=@(); foreach($p in [Diagnostics.Process]::GetProcesses()){{ "
    "if($p.Id -ne $PID){{ $f=''; try{{ $f=$p.Path }}catch{{ $f='' }}; "
    "if($f -and $f.StartsWith($r,[StringComparison]::OrdinalIgnoreCase)){{ $a+=$p }} }} }}; return $a }}; "
    "$script:scanIncomplete=$false; function Busy(){{ $b=@(); $sw=[Diagnostics.Stopwatch]::StartNew(); "
    "$q=New-Object 'Collections.Generic.Queue[string]'; $q.Enqueue($r.TrimEnd('\\')); "
    "while($q.Count -gt 0){{ if($sw.Elapsed.TotalSeconds -gt 20){{ $script:scanIncomplete=$true; break }}; "
    "$d=$q.Dequeue(); $items=$null; "
    "try{{ $items=@(Get-ChildItem -LiteralPath $d -Force -ErrorAction Stop) }}catch{{ "
    "if($d -match '\\\\Microsoft\\\\Windows\\\\(INetCache|Temporary Internet Files|History)(\\\\|$)'){{ "
    "try{{ $acl=Get-Acl -LiteralPath $d; foreach($ar in @($acl.Access | Where-Object {{ $_.AccessControlType -eq 'Deny' }})){{ [void]$acl.RemoveAccessRuleSpecific($ar) }}; Set-Acl -LiteralPath $d -AclObject $acl; $items=@(Get-ChildItem -LiteralPath $d -Force -ErrorAction Stop) }}catch{{ $items=$null }} }}; "
    "if($null -eq $items){{ Write-Host ('Cannot inspect: ' + $d); $script:scanIncomplete=$true; continue }} }}; "
    "foreach($f in $items){{ if($sw.Elapsed.TotalSeconds -gt 20){{ $script:scanIncomplete=$true; break }}; "
    "if($f.Attributes -band [IO.FileAttributes]::ReparsePoint){{ continue }}; "
    "if($f.PSIsContainer){{ $q.Enqueue($f.FullName); continue }}; "
    "try{{ $s=[IO.File]::Open($f.FullName,'Open','Read','None'); $s.Close() }}"
    "catch [IO.IOException]{{ $b+=$f.FullName; if($b.Count -ge 12){{ break }} }}catch{{ $script:scanIncomplete=$true }} }}; "
    "if($b.Count -ge 12){{ break }} }}; return $b }}; "
    "$ps=@(Running); foreach($p in $ps){{ Write-Host ('Closing ' + $p.ProcessName + ' (pid ' + $p.Id + ')'); "
    "try{{ [void]$p.CloseMainWindow() }}catch{{}} }}; "
    "if($ps.Count -gt 0){{ Start-Sleep -Seconds 3; foreach($p in @(Running)){{ try{{ $p.Kill() }}catch{{}} }}; Start-Sleep -Seconds 1 }}; "
    "$left=@(Running); if($left.Count -gt 0){{ foreach($p in $left){{ Write-Host ('Still running: ' + $p.ProcessName) }}; exit 1 }}; "
    "$tmp=Join-Path $r 'PortableData\Temp'; if(Test-Path -LiteralPath $tmp){{ "
    "Get-ChildItem -LiteralPath $tmp -Force -ErrorAction SilentlyContinue | "
    "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }}; "
    "$busy=@(Busy); if($busy.Count -gt 0){{ Start-Sleep -Seconds 1; $busy=@(Busy) }}; "
    "if($busy.Count -gt 0){{ Write-Host 'These files are still open and keep the folder locked:'; "
    "foreach($f in $busy){{ Write-Host ('  ' + $f) }}; exit 1 }}; "
    "if($script:scanIncomplete){{ Write-Host 'Could not complete the file check.'; exit 2 }}; "
    "Write-Host 'Nothing from this folder is running and no file inside is open.'; exit 0\""
)

_STOP_TEMPLATE = r"""@echo off
rem ============================================================================
rem  {title} - free this portable folder
rem
rem  Run this file when the program has been closed but Windows still refuses
rem  to delete or move the folder ("the file is open in another program").
rem
rem  It stops processes whose executable is inside this folder and checks
rem  whether remaining files are shared in a way that blocks deletion.
rem  External processes and handles are not forcibly closed. A bounded check
rem  cannot guarantee that a later delete or move will succeed.
rem ============================================================================
setlocal
set "PORTABLE_ROOT=%~dp0"
if "%PORTABLE_ROOT:~-1%" == "\" set "PORTABLE_ROOT=%PORTABLE_ROOT:~0,-1%"
set "PORTABLE_SELF=%~f0"
set "STOP_ELEVATED="
set "STOP_PAUSE=1"
set "STOP_RC=0"
for %%A in (%*) do (
  if /i "%%~A" == "--elevated" set "STOP_ELEVATED=1"
  if /i "%%~A" == "--nopause" set "STOP_PAUSE="
)
set "PORTABLE_STOP_REPORT=%TEMP%\portable-stop-%RANDOM%-%RANDOM%.txt"
if exist "%PORTABLE_STOP_REPORT%" del /f /q "%PORTABLE_STOP_REPORT%" >nul 2>&1
if not defined PORTABLE_LAUNCHER_NO_UI set "PORTABLE_LAUNCHER_NO_UI=1"

if not exist "%PORTABLE_ROOT%\App\{exe_launcher}" goto fallback
rem The launcher reports its own verdict; do not silently fall back after failure.
"%PORTABLE_ROOT%\App\{exe_launcher}" --stop
if errorlevel 1 goto stillbusy
goto free

:fallback
{powershell}
if errorlevel 1 goto locked
goto free

:locked
if errorlevel 2 goto incomplete
echo.
echo The file check did not finish or files are still open. Close their owners
echo normally and try again. External processes and handles are not forced.
goto stillbusy

:stillbusy
if errorlevel 2 goto incomplete
if exist "%PORTABLE_STOP_REPORT%" (
  echo.
  type "%PORTABLE_STOP_REPORT%"
  del /f /q "%PORTABLE_STOP_REPORT%" >nul 2>&1
)
echo.
echo The folder is STILL locked. The names above say who holds it:
echo   - a program with a window: close that window;
echo   - explorer.exe: close the folder window and the preview pane;
echo   - an antivirus: wait a few seconds and run this file again.
set "STOP_RC=1"
goto done

:incomplete
if exist "%PORTABLE_STOP_REPORT%" (
  echo.
  type "%PORTABLE_STOP_REPORT%"
  del /f /q "%PORTABLE_STOP_REPORT%" >nul 2>&1
)
echo.
echo Could not verify every path in the folder (see the details above).
echo Running processes from this folder were stopped and no open file lock was
echo confirmed, but an inaccessible path or timeout prevented a full check.
echo Running StopPortable.cmd as Administrator can check protected folders.
set "STOP_RC=1"
goto done

:free
if exist "%PORTABLE_STOP_REPORT%" (
  type "%PORTABLE_STOP_REPORT%"
  del /f /q "%PORTABLE_STOP_REPORT%" >nul 2>&1
)
echo.
echo The folder is free: it can be deleted, moved or copied now.
set "STOP_RC=0"
goto done

:done
if exist "%PORTABLE_STOP_REPORT%" del /f /q "%PORTABLE_STOP_REPORT%" >nul 2>&1
if defined STOP_PAUSE pause
endlocal & exit /b %STOP_RC%
"""


def render_stop_cmd(cfg: LauncherConfig,
                    exe_launcher_name: str = "LaunchPortable.exe") -> str:
    """Аварийный скрипт «освободить папку» в корне портатива."""
    return ensure_ascii_bat(_STOP_TEMPLATE.format(
        title=_bat_echo(ascii_display(cfg.app_name)),
        exe_launcher=exe_launcher_name,
        powershell=_STOP_PS_FALLBACK.format(),
    ))


# --- UpdatePortable.cmd (обновление программы внутри портатива) ---------------

#: Имя скрипта обновления в корне портатива.
UPDATE_SCRIPT_NAME = "UpdatePortable.cmd"

_UPDATE_TEMPLATE = r"""@echo off
rem ============================================================================
rem  {title} - update the program INSIDE this portable folder
rem
rem  Usage:
rem    UpdatePortable.cmd                  use the update the program already
rem                                        downloaded, or download the latest one
rem    UpdatePortable.cmd Setup.exe        install from this installer
rem                                        (or drag the installer onto this file)
rem    UpdatePortable.cmd https://...      download the installer from this URL
rem    UpdatePortable.cmd --rollback       bring back the previous version
rem
rem  The new version is installed into a temporary folder first and only then
rem  swapped into App.  The old version is kept in Updates\backup, your data in
rem  PortableData is never touched.  The program's own "restart to update"
rem  button is intercepted by the launcher and ends up in the same procedure.
rem ============================================================================
setlocal
set "PORTABLE_ROOT=%~dp0"
if not exist "%PORTABLE_ROOT%App\{exe_launcher}" (
  echo {exe_launcher} was not found in the App folder.
  pause
  exit /b 1
)
if /i "%~1" == "--rollback" (
  start "" /wait "%PORTABLE_ROOT%App\{exe_launcher}" %*
  exit /b
)
rem The launcher is a windowed program: /wait keeps this script (and the
rem exit code) in step with it.
start "" /wait "%PORTABLE_ROOT%App\{exe_launcher}" --update %*
exit /b %errorlevel%
"""


_UPDATE_EXTERNAL_TARGET_TEMPLATE = r"""@echo off
rem This app runs from outside App; the generic updater must not stage over it.
echo {title} is launched from outside the App folder:
echo   {target}
echo.
echo UpdatePortable only stages applications into App and is disabled here.
echo Use the application's own supported updater, then test the portable again.
exit /b 2
"""


def render_update_cmd(cfg: LauncherConfig,
                      exe_launcher_name: str = "LaunchPortable.exe") -> str:
    """Скрипт обновления; внешние webdeploy-клиенты не подменяются в App."""
    target = _win_rel(cfg.target_exe_rel)
    if not target.casefold().startswith("app\\"):
        return ensure_ascii_bat(_UPDATE_EXTERNAL_TARGET_TEMPLATE.format(
            title=_bat_echo(ascii_display(cfg.app_name)),
            target=_bat_echo(ascii_display(target, fallback="external target")),
        ))
    return ensure_ascii_bat(_UPDATE_TEMPLATE.format(
        title=_bat_echo(ascii_display(cfg.app_name)),
        exe_launcher=exe_launcher_name,
    ))


#: Известные программы с собственным апдейтером. Это ТЕ ЖЕ данные, что в
#: ``portable_launcher_entry.UPDATE_PROFILES``: сборщик записывает их в
#: ``launcher_config.json`` явно, а встроенная копия нужна лончеру только для
#: портативов, собранных до появления блока ``update``. Тест следит за тем,
#: чтобы копии не разошлись.
UPDATE_PROFILES = (
    ("ollama", {
        "engine": "inno",
        "source_url": "https://ollama.com/download/OllamaSetup.exe",
        "staged": [
            "AppData/Local/Ollama/updates_v2/*/*.exe",
            "AppData/Local/Ollama/updates/*/*.exe",
            "AppData/Local/Ollama/OllamaSetup.exe",
        ],
        "handoff": ["AppData/Local/Ollama/OllamaSetup.exe"],
        "markers": ["AppData/Local/Ollama/upgraded"],
        "installer_names": ["ollamasetup*"],
    }),
    ("opencode", {
        "engine": "nsis",
        "source_url": ("https://github.com/anomalyco/opencode/releases/"
                       "latest/download/opencode-desktop-win-x64.exe"),
        "staged": [
            "AppData/Local/*opencode*/pending/*.exe",
            "AppData/Local/*OpenCode*/pending/*.exe",
            "User/AppData/Local/*opencode*/pending/*.exe",
            "User/AppData/Local/*OpenCode*/pending/*.exe",
        ],
        "handoff": [],
        "markers": [],
        "installer_names": ["opencode-desktop-win-*.exe", "~nsu*.tmp"],
        "download_is_consent": True,
        # Обновление OpenCode всегда идёт распаковкой установщика без его
        # запуска: NSIS electron-builder в портативе завершается кодом 2 и не
        # кладёт программу в папку. Распаковка (app-64.7z внутри NSIS) этого
        # не делает и Windows не меняет. См. portable_launcher_entry.
        "prefer_unpack": True,
    }),
)


def update_settings(cfg: "LauncherConfig") -> Optional[Dict[str, object]]:
    """Блок ``update`` для launcher_config.json или ``None``.

    Явные настройки (``cfg.update``) перекрывают профиль. Для программ без
    профиля и без явных настроек блока нет: ручное обновление
    (``UpdatePortable.cmd``) всё равно работает, а родной апдейтер лончер не
    трогает - он не знает, по каким следам его узнавать.
    """
    names = [cfg.app_name, cfg.target_exe_rel, cfg.launcher_target_rel]
    names.extend(f"{t.name} {t.rel_path}" for t in cfg.targets)
    haystack = " ".join(str(n) for n in names).casefold()
    block: Dict[str, object] = {}
    for marker, profile in UPDATE_PROFILES:
        if marker in haystack:
            block = {k: (list(v) if isinstance(v, list) else v)
                     for k, v in profile.items()}
            break
    block.update(cfg.update or {})
    return block or None


#: Известные программы с фоновым сервисом на фиксированном порту. Это ТЕ ЖЕ
#: данные, что в ``portable_launcher_entry.SERVICE_PORT_PROFILES``: сборщик
#: записывает их в ``launcher_config.json`` явно, а встроенная копия нужна
#: лончеру для портативов, собранных до появления блока ``service_ports``.
#: Тест следит за тем, чтобы копии не разошлись.
#:
#: Зачем это: OpenCode Desktop поднимает управляемый сервис на ЗАФИКСИРОВАННОМ
#: порту (28894) и при занятом порте падает ещё до окна с «Desktop IPC handler
#: failed: Managed service port ... is already in use». Лончер перед стартом
#: добивает свой остаток прошлого запуска, чужой процесс не трогает, а
#: программе переносит порт через её же конфиг
#: (%USERPROFILE%\.config\opencode\service.json - рекомендация самого OpenCode).
SERVICE_PORT_PROFILES = (
    ("opencode", {
        #: Управляемый сервис OpenCode на Windows: 28894 в актуальных версиях
        #: (до 2.0.33 - 45278). Соседний +1 используют только локальные сборки,
        #: поэтому он не проверяется: чужой процесс на соседнем порту дал бы
        #: ложное «перенаправление».
        "defaults": [28894],
        #: Адрес переопределения порта из документации OpenCode:
        #: {"port": <свободный>} в %USERPROFILE%\.config\opencode\service.json.
        #: ``base: "data"`` - путь относительно папки данных портатива
        #: (PortableData), куда лончер направляет %USERPROFILE%.
        "config_files": [
            {"base": "data",
             "path": "User/.config/opencode/service.json",
             "key": "port"},
        ],
    }),
)


def service_port_settings(cfg: "LauncherConfig") -> Dict[str, object]:
    """Блок ``service_ports`` для launcher_config.json или пустой словарь.

    Профиль программы (см. SERVICE_PORT_PROFILES) опознаётся по имени и путям
    exe; явные настройки (``cfg.service_ports``) перекрывают его по ключам.
    Блок не пишется вовсе, если программе некуда писать переопределение порта
    и нечего проверять.
    """
    names = [cfg.app_name, cfg.target_exe_rel, cfg.launcher_target_rel]
    names.extend(f"{t.name} {t.rel_path}" for t in cfg.targets)
    haystack = " ".join(str(n) for n in names).casefold()
    profile: Dict[str, object] = {}
    for marker, item in SERVICE_PORT_PROFILES:
        if marker in haystack:
            profile = dict(item)
            break
    # ``config_files`` - список словарей: копируем глубже, чтобы явный блок
    # не разделял записи профиля с константой.
    files = profile.get("config_files")
    if isinstance(files, list):
        profile["config_files"] = [
            dict(inner) if isinstance(inner, dict) else inner for inner in files]
    explicit = cfg.service_ports or {}
    if isinstance(explicit, dict) and explicit.get("enabled") is False:
        return {}
    if isinstance(explicit, dict):
        profile.update(explicit)
    return profile


# --- Вход в аккаунт через внешний браузер -------------------------------------

#: Параметры BrowserLoginBridge. Они записываются в каждый новый конфиг, а
#: отсутствие блока в старом конфиге тоже означает включённую защиту.
BROWSER_LOGIN_DEFAULTS: Dict[str, object] = {
    "enabled": True,
    "connect_host_profile": True,
    "clean_duplicates": True,
    "poll_seconds": 0.3,
}

#: Каталоги профилей и обновляторов браузеров: (переменная, путь от неё).
#: Список дублируется в автономном portable_launcher_entry.py; тесты
#: проверяют, что обе копии не разошлись. Это не выбор браузера: актуальный
#: default определяется отдельно через UserChoice и команду его ProgID.
BROWSER_PROFILE_DIRS: Tuple[Tuple[str, str], ...] = (
    ("LOCALAPPDATA", "Google/Chrome"),
    ("LOCALAPPDATA", "Microsoft/Edge"),
    ("LOCALAPPDATA", "BraveSoftware"),
    ("LOCALAPPDATA", "Vivaldi"),
    ("LOCALAPPDATA", "Chromium"),
    ("LOCALAPPDATA", "Thorium"),
    ("APPDATA", "Opera Software"),
    ("LOCALAPPDATA", "Opera Software"),
    ("APPDATA", "Yandex"),
    ("LOCALAPPDATA", "Yandex"),
    ("APPDATA", "Mozilla"),
    ("LOCALAPPDATA", "Mozilla"),
    ("APPDATA", "zen"),
    ("LOCALAPPDATA", "zen"),
    ("LOCALAPPDATA", "Google/Update"),
    ("LOCALAPPDATA", "Google/GoogleUpdater"),
)

_PROGRAM_SUFFIXES: Tuple[str, ...] = (".exe", ".dll")


def browser_profile_pairs() -> Tuple[Tuple[str, str], ...]:
    """Каталоги браузеров в порядке «профиль, затем обновлятор»."""
    return BROWSER_PROFILE_DIRS


def browser_dir_holds_program(path, max_depth: int = 3) -> bool:
    """True, если каталог содержит exe/dll, а не только профиль браузера.

    У per-user установок браузера профиль и программа могут делить один
    каталог. Удалять такой каталог как «дубликат» нельзя: вместе с ним
    исчезнет сам браузер или его обновлятор, и Windows начнёт запускать
    установщик заново.
    """
    if not path:
        return False
    root = str(path).replace("\\", os.sep)
    base_depth = root.rstrip(os.sep).count(os.sep)
    try:
        for current, dirs, files in os.walk(root, followlinks=False):
            depth = current.rstrip(os.sep).count(os.sep) - base_depth
            if depth >= max_depth:
                dirs[:] = []
            for name in files:
                if name.casefold().endswith(_PROGRAM_SUFFIXES):
                    dirs[:] = []
                    return True
    except OSError:
        return False
    return False


def browser_login_settings(cfg: "LauncherConfig") -> Dict[str, object]:
    """Вернуть effective-настройки защиты входа для launcher_config.json."""
    settings = dict(BROWSER_LOGIN_DEFAULTS)
    explicit = cfg.browser_login or {}
    if isinstance(explicit, dict):
        settings.update(explicit)
    if settings.get("enabled") is not False:
        settings["enabled"] = True
    return settings


# --- Вспомогательные лаунчеры и меню ------------------------------------------

def render_main_alias_bat() -> str:
    """An ASCII-only alias for the default launcher, without embedding paths."""
    return ("@echo off\r\n"
            "rem Portablizer main launcher alias\r\n"
            "call \"%~dp0Launch.bat\" %*\r\n"
            "exit /b %ERRORLEVEL%\r\n")


def render_companion_bat(cfg: LauncherConfig, target: TargetInfo) -> str:
    """Создаёт надёжный короткий вызов общего портативного лончера.

    ``call`` здесь обязателен: обычный запуск одного BAT из другого передаёт
    управление навсегда и скрывает код ошибки. Вспомогательным GUI также
    разрешается временно импортировать machine-настройки через UAC.
    """
    title = ascii_display(f"{cfg.app_name} - {target.name}")
    rel = _win_rel(target.rel_path)
    machine = " --machine-registry" if target.role != "main" else ""
    text = (
        "@echo off\r\n"
        "setlocal EnableExtensions\r\n"
        "rem ===========================================================================\r\n"
        f"rem  {title} - companion portable launcher\r\n"
        f"rem  Target: {rel}\r\n"
        "rem ===========================================================================\r\n"
        "for %%I in (\"%~dp0.\") do set \"PORTABLE_LAUNCHER_DIR=%%~fI\"\r\n"
        f"call \"%PORTABLE_LAUNCHER_DIR%\\Launch.bat\"{machine} --target \"{_bat_set_value(rel)}\" %*\r\n"
        "set \"PORTABLE_COMPANION_RC=%ERRORLEVEL%\"\r\n"
        "endlocal & exit /b %PORTABLE_COMPANION_RC%\r\n"
    )
    return ensure_ascii_bat(text)


def render_companion_vbs(cfg: LauncherConfig, target: TargetInfo) -> str:
    """Создаёт Launch_<Name>.vbs для скрытого запуска вспомогательного файла."""
    rel = _win_rel(target.rel_path)
    text = (
        "' Starts companion target without showing a console window.\r\n"
        "Option Explicit\r\n"
        "Dim shell, fso, root, args, i, line\r\n"
        "Set shell = CreateObject(\"WScript.Shell\")\r\n"
        "Set fso = CreateObject(\"Scripting.FileSystemObject\")\r\n"
        "root = fso.GetParentFolderName(WScript.ScriptFullName)\r\n"
        "args = \"\"\r\n"
        "For i = 0 To WScript.Arguments.Count - 1\r\n"
        "    args = args & \" \" & Chr(34) & WScript.Arguments(i) & Chr(34)\r\n"
        "Next\r\n"
        f"line = Chr(34) & root & \"\\Launch.bat\" & Chr(34) & \" --nopause --target \" & Chr(34) & \"{rel}\" & Chr(34) & args\r\n"
        "shell.Run line, 0, False\r\n"
    )
    return ensure_ascii_bat(text)


def render_menu_bat(cfg: LauncherConfig) -> str:
    """Создаёт Launch_Menu.bat для интерактивного выбора программы."""
    title = ascii_display(f"{cfg.app_name} - Menu")
    text = (
        "@echo off\r\n"
        "setlocal EnableExtensions\r\n"
        "rem ===========================================================================\r\n"
        f"rem  {title} - portable interactive menu\r\n"
        "rem ===========================================================================\r\n"
        "for %%I in (\"%~dp0.\") do set \"PORTABLE_LAUNCHER_DIR=%%~fI\"\r\n"
        "\"%PORTABLE_LAUNCHER_DIR%\\Launch.bat\" --menu %*\r\n"
    )
    return ensure_ascii_bat(text)


# --- Python лончер (для сборки launcher.exe) ---------------------------------

#: Починка испорченного JSON — одна реализация на двух потребителей: сам
#: Portablizer (``repair_json_escapes`` ниже) и запасной ``launcher.py`` внутри
#: портатива. Текст хранится **строкой** и вставляется в шаблон при импорте, а
#: не достаётся через ``inspect.getsource``: в собранном PyInstaller-EXE
#: исходников на диске нет, и ``getsource`` падал при старте
#: (``OSError: could not get source code`` — Portablizer.exe не запускался).
_REPAIR_JSON_SOURCE = r'''def repair_json_escapes(text):
    r"""Double the "single" backslashes inside JSON strings.

    A Windows path written into a JSON string without escaping
    (``"root": "E:\Backup"``) turns the file into invalid JSON and every
    launcher fails with ``Invalid \escape``.  Real escape sequences
    (``\\``, ``\"``, ``\n``, ``\uXXXX``) are left alone, so a healthy file
    stays byte for byte the same.
    """
    result = []
    in_string = False
    index = 0
    valid = set('"\\/bfnrtu')
    while index < len(text):
        symbol = text[index]
        if not in_string:
            result.append(symbol)
            if symbol == '"':
                in_string = True
            index += 1
            continue
        if symbol == "\\":
            following = text[index + 1:index + 2]
            if following and following in valid:
                result.append(symbol + following)
                index += 2
                continue
            result.append("\\\\")
            index += 1
            continue
        result.append(symbol)
        if symbol == '"':
            in_string = False
        index += 1
    return "".join(result)'''

#: Выполняем ту же строку — модульная функция и текст в портативе совпадают
#: побайтно, разъехаться им негде.
exec(compile(_REPAIR_JSON_SOURCE, "<portable_launcher_repair>", "exec"))


_PY_LAUNCHER = r'''#!/usr/bin/env python3
"""Портативный лончер (сгенерировано Portablizer).

Собирается в launcher.exe (PyInstaller, --noconsole) или запускается как есть.
Логика повторяет Launch.bat: изоляция профиля, подстановка пути в захваченный
реестр, запуск программы и возврат реестра чужого ПК в исходное состояние.
"""
import json
import os
import re
import subprocess
import sys

NO_WINDOW = 0x08000000 if sys.platform.startswith("win") else 0


def portable_root():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def reg(*args):
    if not sys.platform.startswith("win"):
        return 1
    try:
        return subprocess.run(["reg", *args], check=False,
                              creationflags=NO_WINDOW).returncode
    except OSError:
        return 1


def _read_reg_text(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16"), "utf-16"
    return raw.decode("utf-8-sig"), "utf-8"


_BROWSER_PROGID_PREFIXES = (
    "chromehtml", "chromiumhtm", "msedgehtm", "firefoxurl",
    "firefoxhtml", "bravehtml", "vivaldihtm", "yandexhtml",
    "yandexbrowser", "duckduckgohtml", "archtml", "operastable", "operagxstable",
    "operairstable", "operacryptostable",
)


def filter_external_browser_registry(text):
    """Keep app deep links, but never import/export the default browser."""
    kept = []
    skip = False
    dropped = False
    roots = (
        r"software\clients\startmenuinternet",
        r"software\registeredapplications",
        r"software\microsoft\windows\shell\associations\urlassociations",
        r"software\microsoft\windows\currentversion\applicationassociations",
    )
    schemes = {
        "http", "https", "ftp", "ftps", "file", "mailto", "tel",
        "callto", "sms", "news", "nntp", "feed", "webcal", "irc",
        "ircs", "magnet", "microsoft-edge", "ms-settings", "search-ms",
    }
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            header = stripped.strip("[]").lstrip("-")
            parts = [part for part in header.split("\\") if part]
            if parts and parts[0].upper() in (
                    "HKCU", "HKEY_CURRENT_USER", "HKLM",
                    "HKEY_LOCAL_MACHINE"):
                parts = parts[1:]
            elif parts and parts[0].upper() in ("HKU", "HKEY_USERS"):
                parts = parts[2:]
            elif parts and parts[0].upper() in ("HKCR", "HKEY_CLASSES_ROOT"):
                parts = ["Software", "Classes"] + parts[1:]
            path = "\\".join(parts).casefold()
            if path.startswith("software\\wow6432node\\"):
                path = "software\\" + path[len("software\\wow6432node\\"):]
            skip = any(path == root or path.startswith(root + "\\")
                       for root in roots)
            match = re.search(
                r"(?i)^software\\classes\\([a-z0-9][a-z0-9+.-]*)(?:\\|$)",
                path,
            )
            if match:
                handler = match.group(1).lower()
                skip = skip or handler in schemes or handler.startswith(
                    _BROWSER_PROGID_PREFIXES)
            dropped = dropped or skip
        if not skip:
            kept.append(line)
    if not dropped:
        return text
    if not any(line.lstrip().startswith("[") for line in kept):
        return ""
    return "\n".join(kept).strip() + "\n\n"


def reg_import(path, root, token, runtime):
    """Import a .reg file with the location marker expanded to this folder.

    The marker lives in ``portable.reg``/``portable_machine.reg`` and in the
    session exports.  Importing it verbatim would put the literal text
    ``@@PORTABLE_ROOT@@\\App`` into the registry; the program's own updater
    then tries to install into a folder with that name and fails with
    "Error opening file for writing".  Never import a file that still has it.
    """
    try:
        text, encoding = _read_reg_text(path)
    except OSError:
        return 1 if token else reg("import", path)
    filtered = filter_external_browser_registry(text)
    if not filtered:
        return 0
    if filtered == text and (not token or token.casefold() not in text.casefold()):
        return reg("import", path)
    fixed = filtered
    if token:
        fixed = fixed.replace(token, root.replace("\\", "\\\\"))
        fixed = fixed.replace(token, root)
        if token.casefold() in fixed.casefold():
            return 1
    temporary = os.path.join(runtime, "_imported_%d.reg" % os.getpid())
    os.makedirs(runtime, exist_ok=True)
    with open(temporary, "w", encoding=encoding, newline="\r\n") as fh:
        fh.write(fixed)
    code = reg("import", temporary)
    try:
        os.remove(temporary)
    except OSError:
        pass
    return code


def reg_export(key, path, root, token):
    """Export a key and replace this folder with the portable marker."""
    if os.path.exists(path):
        os.remove(path)
    code = reg("export", key, path, "/y")
    if code != 0:
        return code
    try:
        text, encoding = _read_reg_text(path)
    except OSError:
        return code
    text = filter_external_browser_registry(text)
    if not text:
        try:
            os.remove(path)
        except OSError:
            pass
        return code
    if token:
        text = text.replace(root.replace("\\", "\\\\"), token)
        text = text.replace(root, token)
    with open(path, "w", encoding=encoding, newline="\r\n") as fh:
        fh.write(text)
    return code


def _reg_value_names(path):
    """Section -> value tokens; enough to find additions, not to rewrite data."""
    sections = {}
    try:
        text, _encoding = _read_reg_text(path)
    except OSError:
        return sections
    current = None
    for line in text.splitlines():
        header = re.match(r"^\[(?!-)(.+)\]\s*$", line)
        if header:
            current = header.group(1)
            sections.setdefault(current, {})
            continue
        value = re.match(r'^(@|"(?:\\.|[^"])+")\s*=', line)
        if current is not None and value:
            sections[current][value.group(1).casefold()] = value.group(1)
    return sections


def prune_added_registry_values(baseline, current, output):
    """Write deletion-only REG for keys/values absent from the baseline."""
    old = _reg_value_names(baseline)
    new = _reg_value_names(current)
    lines = ["Windows Registry Editor Version 5.00", ""]
    added_roots = []
    for key in sorted(set(new) - set(old), key=lambda item: (len(item), item)):
        folded = key.casefold()
        if any(folded.startswith(root.casefold() + "\\")
               for root in added_roots):
            continue
        added_roots.append(key)
        lines += ["[-" + key + "]", ""]
    for key in sorted(set(old) & set(new)):
        names = [new[key][name] for name in sorted(set(new[key]) - set(old[key]))]
        if not names:
            continue
        lines.append("[" + key + "]")
        lines.extend(name + "=-" for name in names)
        lines.append("")
    try:
        with open(output, "w", encoding="utf-16", newline="\r\n") as handle:
            handle.write("\n".join(lines))
        return True
    except OSError:
        return False


@@REPAIR_JSON@@


def load_config(root):
    """Read launcher_config.json, repairing a broken JSON instead of dying."""
    path = os.path.join(root, "launcher_config.json")
    with open(path, "r", encoding="utf-8-sig") as fh:
        text = fh.read()
    try:
        return json.loads(text)
    except ValueError:
        repaired = repair_json_escapes(text)
        cfg = json.loads(repaired)  # a truly broken file still raises
        try:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(repaired)
        except OSError:
            pass
        return cfg


def main():
    root = portable_root()
    cfg = load_config(root)

    data = os.path.join(root, cfg.get("data_dir_name", "PortableData"))
    appdata = os.path.join(data, "AppData", "Roaming")
    localappdata = os.path.join(data, "AppData", "Local")
    userprofile = os.path.join(data, "User")
    temp = os.path.join(data, "Temp")
    programdata = os.path.join(data, "ProgramData")
    session = os.path.join(data, "Registry")
    backup = os.path.join(data, "RegistryHostBackup")

    public = os.path.join(data, "Public")
    # Pre-create the whole profile tree. Some programs (game DRM / Steam
    # emulators especially) create their data folder without first making the
    # intermediate directories and abort with an obscure "Internal error 0x06:
    # System error!" when a parent is missing. Creating them up front avoids it.
    for path in (appdata, localappdata, os.path.join(localappdata, "Temp"),
                 userprofile, temp, programdata, public, session, backup,
                 os.path.join(userprofile, "Documents"),
                 os.path.join(userprofile, "Documents", "My Games"),
                 os.path.join(userprofile, "Desktop"),
                 os.path.join(userprofile, "Downloads"),
                 os.path.join(userprofile, "Saved Games"),
                 os.path.join(userprofile, "AppData", "LocalLow"),
                 os.path.join(public, "Documents"),
                 os.path.join(public, "Desktop"),
                 os.path.join(public, "Downloads")):
        os.makedirs(path, exist_ok=True)

    env = dict(os.environ)
    env.update({
        "APPDATA": appdata,
        "LOCALAPPDATA": localappdata,
        "USERPROFILE": userprofile,
        "TEMP": temp, "TMP": temp,
        "PROGRAMDATA": programdata,
        "PUBLIC": public,
        "PORTABLE_APP": "1",
    })
    if root[1:2] == ":":
        env["HOMEDRIVE"] = root[:2]
        env["HOMEPATH"] = userprofile[2:]

    for rel in cfg.get("path_prepend", []):
        env["PATH"] = (os.path.join(root, rel.replace("/", os.sep))
                       + os.pathsep + env.get("PATH", ""))
    for key, value in cfg.get("extra_env", {}).items():
        env[key] = os.path.expandvars(value)

    registry = cfg.get("registry", {})
    keys = registry.get("keys", [])
    created = set(registry.get("created_keys", []))
    windows = sys.platform.startswith("win")
    active = bool(registry.get("enabled")) and windows

    if active:
        for index, key in enumerate(keys):
            path = os.path.join(backup, "k%02d.reg" % index)
            absent = os.path.join(backup, "k%02d.absent" % index)
            if not os.path.exists(path) and not os.path.exists(absent):
                if reg("export", key, path, "/y") != 0:
                    # Только query после неудачного export отличает отсутствие
                    # ключа от ошибки доступа. Неизвестное состояние не удаляем.
                    if reg("query", key) != 0:
                        try:
                            with open(absent, "w", encoding="ascii"):
                                pass
                        except OSError:
                            pass
        token = registry.get("root_token") or ""
        saved = [f for f in os.listdir(session) if f.lower().endswith(".reg")]
        machine = os.path.join(root, registry.get("machine_file", ""))
        if saved:
            # A non-elevated run may have no saved HKLM export. Seed it first.
            if registry.get("machine_file") and os.path.exists(machine):
                reg_import(machine, root, token, session)
            for name in sorted(saved):
                reg_import(os.path.join(session, name), root, token, session)
        else:
            initial = os.path.join(root, registry.get("file", "portable.reg"))
            if os.path.exists(initial):
                reg_import(initial, root, token, session)
            if registry.get("machine_file") and os.path.exists(machine):
                reg_import(machine, root, token, session)

    # Разбор аргументов для выбора цели
    target_rel = cfg["target_exe_rel"]
    custom_target = None
    argv = list(sys.argv[1:])

    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--launcher" and cfg.get("launcher_target_rel"):
            custom_target = cfg["launcher_target_rel"]
            argv.pop(i)
            continue
        if (arg == "--config" or arg == "--settings") and cfg.get("config_target_rel"):
            custom_target = cfg["config_target_rel"]
            argv.pop(i)
            continue
        if arg == "--target" and i + 1 < len(argv):
            custom_target = argv[i + 1]
            argv.pop(i)
            argv.pop(i)
            continue
        if arg == "--list":
            print(f"Detected targets in {cfg.get('app_name', 'App')}:")
            for t in cfg.get("targets", []):
                print(f"  [{t.get('role', 'target')}] {t.get('name')}: {t.get('rel_path')}")
            return 0
        if arg == "--menu":
            targets = cfg.get("targets", [])
            if targets:
                print("=======================================================")
                print(f" {cfg.get('app_name', 'App')} - Launcher Menu")
                print("=======================================================")
                for idx, t in enumerate(targets, 1):
                    print(f"  [{idx}] {t.get('name')}: {t.get('rel_path')}")
                print("  [0] Exit")
                print("=======================================================")
                try:
                    choice = input(f"Select option [0-{len(targets)}]: ").strip()
                    if choice == "0":
                        return 0
                    choice_num = int(choice)
                    if 1 <= choice_num <= len(targets):
                        custom_target = targets[choice_num - 1]["rel_path"]
                except (ValueError, EOFError, KeyboardInterrupt):
                    pass
            argv.pop(i)
            continue
        i += 1

    if custom_target:
        target_rel = custom_target

    target = os.path.join(root, target_rel.replace("/", os.sep))
    if not os.path.exists(target):
        alt = os.path.join(root, "App", target_rel.replace("/", os.sep))
        if os.path.exists(alt):
            target = alt
        else:
            print("ERROR: program not found:", target)
            return 1

    code = subprocess.run([target] + cfg.get("target_args", []) + argv,
                          cwd=os.path.dirname(target), env=env).returncode

    if active and registry.get("restore_on_exit", True):
        token = registry.get("root_token") or ""
        for index, key in enumerate(keys):
            path = os.path.join(session, "k%02d.reg" % index)
            reg_export(key, path, root, token)
            saved_backup = os.path.join(backup, "k%02d.reg" % index)
            absent = os.path.join(backup, "k%02d.absent" % index)
            if os.path.exists(saved_backup):
                prune = os.path.join(session, "prune%02d.reg" % index)
                if prune_added_registry_values(saved_backup, path, prune):
                    if (reg("import", prune) == 0
                            and reg("import", saved_backup) == 0):
                        os.remove(saved_backup)
                    try:
                        os.remove(prune)
                    except OSError:
                        pass
                elif reg("import", saved_backup) == 0:
                    os.remove(saved_backup)
            elif os.path.exists(absent):
                if reg("delete", key, "/f") == 0:
                    os.remove(absent)
    return code


if __name__ == "__main__":
    sys.exit(main())
'''


#: Запасной лончер — отдельный скрипт: общая функция вставляется в его текст
#: тем же исходником, что выполняется здесь (двух копий кода нет).
_PY_LAUNCHER = _PY_LAUNCHER.replace(
    "@@REPAIR_JSON@@", _REPAIR_JSON_SOURCE.strip(),
)


def render_py_launcher(cfg: LauncherConfig) -> str:
    return _PY_LAUNCHER


#: Программы, которые входят в аккаунт ключом из профиля пользователя.
#: Ключ переносится в портатив только для них — копировать закрытый ключ
#: произвольной программы без её ведома незачем. Маркер ищется в имени
#: программы и путях её исполняемых файлов (без учёта регистра).
IDENTITY_PROFILES = (
    ("ollama", (".ollama/id_ed25519", ".ollama/id_ed25519.pub")),
)


def identity_settings(cfg: "LauncherConfig") -> Optional[Dict[str, object]]:
    """Блок ``identity`` для launcher_config.json, если программе нужен ключ."""
    names = [cfg.app_name, cfg.target_exe_rel, cfg.launcher_target_rel]
    names.extend(f"{t.name} {t.rel_path}" for t in cfg.targets)
    haystack = " ".join(str(n) for n in names).casefold()
    for marker, files in IDENTITY_PROFILES:
        if marker in haystack:
            return {"import_from_host": True, "files": list(files)}
    return None


def installed_entry_records(keys: Sequence[str],
                            displays: Sequence[str] = ()) -> List[Dict[str, str]]:
    """Записи списка приложений в виде секции ``host_cleanup.records``.

    ``keys`` — полные пути ключей (``HKCU\\Software\\...\\Uninstall\\{GUID}_is1``),
    ``displays`` — их названия для журнала (порядок совпадает). Путь обязан
    лежать внутри Uninstall: лончер удаляет только такие ключи.
    """
    records: List[Dict[str, str]] = []
    for index, key in enumerate(keys):
        text = str(key or "").strip()
        if not text or "\\" not in text:
            continue
        hive, _sep, path = text.partition("\\")
        hive_key = hive.casefold()
        short_hive = ("HKCU" if hive_key in {"hkcu", "hkey_current_user"}
                      else "HKLM" if hive_key in {"hklm", "hkey_local_machine"}
                      else "")
        if not short_hive:
            continue
        lowered = path.casefold()
        if "\\currentversion\\uninstall\\" not in "\\" + lowered:
            continue
        display = ""
        if index < len(displays):
            display = str(displays[index] or "")
        records.append({
            "hive": short_hive,
            "path": path,
            "display": display,
        })
    return records


def render_config_json(cfg: LauncherConfig) -> str:
    targets_data = [
        {
            "name": t.name,
            "rel_path": t.rel_path,
            "role": t.role,
            "description": t.description,
            "bat_name": t.bat_name,
            "vbs_name": t.vbs_name,
        }
        for t in cfg.targets
    ]
    payload = {
        "generated_by": f"Portablizer {__version__}",
        "app_name": cfg.app_name,
        "target_exe_rel": cfg.target_exe_rel,
        "launcher_target_rel": cfg.launcher_target_rel,
        "config_target_rel": cfg.config_target_rel,
        "launcher_aliases": cfg.launcher_aliases,
        "targets": targets_data,
        "target_args": cfg.target_args,
        "data_dir_name": cfg.data_dir_name,
        "extra_env": cfg.extra_env,
        "path_prepend": cfg.path_prepend,
        "redirect_known_folders": cfg.redirect_known_folders,
        # Сквозные сохранения: одно хранилище сейвов для прямого запуска
        # exe, лончера и комплектного launcher'а (см. core/saves.py).
        "shared_saves": cfg.shared_saves,
        # Системные сетевые компоненты (драйвер TAP-Windows, службы):
        # лончер проверяет их перед стартом и досоздаёт недостающее.
        "netstack": cfg.netstack,
        # Чего не хватает на чужом ПК: лончер проверяет этот список перед
        # стартом и называет пакет вместо системной ошибки про DLL.
        "runtime_requirements": cfg.runtime_requirements,
        # Пакеты для Redist/Install-Redist.cmd; запускаются только вручную.
        "runtime_installers": cfg.runtime_installers,
        "runtime_install_script": (
            f"{REDIST_DIR_NAME}/{REDIST_SCRIPT_NAME}"
            if cfg.runtime_installers else ""),
        # Как завершать сеанс. Лончер обязан отпустить папку: ничего
        # запущенного из портатива не должно пережить его самого.
        "shutdown": {
            "spawn_grace": cfg.shutdown_spawn_grace,
            "idle_grace": cfg.shutdown_idle_grace,
            "close_grace": cfg.shutdown_close_grace,
            "max_wait": cfg.shutdown_max_wait,
            "kill_leftovers": cfg.shutdown_kill_leftovers,
            # Кто держит файлы папки — и как это прекратить.
            "deep_check": cfg.shutdown_deep_check,
            "handle_budget": cfg.shutdown_handle_budget,
            "purge_temp": cfg.shutdown_purge_temp,
        },
        "registry": {
            "enabled": cfg.apply_registry,
            "file": cfg.reg_file_name,
            "machine_file": cfg.machine_reg_file_name,
            "root_token": ROOT_TOKEN if cfg.registry_has_root_token else "",
            "restore_on_exit": True,
            "keys": consolidate_root_keys(cfg.registry_keys),
            "created_keys": consolidate_root_keys(cfg.registry_created_keys),
        },
    }
    # Следы установки на компьютере-сборщике: запись в списке приложений и
    # проверка при каждом запуске. Лончер удаляет только запись, доказуемо
    # указывающую внутрь портатива (в том числе в его прежнее место).
    payload["host_cleanup"] = {
        "hide_installed_entry": bool(cfg.hide_installed_entry),
        "remove_orphan_entries": bool(cfg.remove_orphan_entries),
        "records": [
            {
                "hive": str(item.get("hive") or ""),
                "path": str(item.get("path") or ""),
                "display": str(item.get("display") or ""),
            }
            for item in cfg.host_cleanup_records
            if isinstance(item, dict) and item.get("path")
        ],
    }
    # Потолок предстартовых шагов лончера: значение видно в конфиге и его
    # можно поднять/обнулить для конкретного портатива.
    payload["prelaunch_budget_seconds"] = cfg.prelaunch_budget_seconds
    if cfg.language:
        payload["language"] = cfg.language
    # Относительные пути: корень портатива нигде в конфиге не записан
    # абсолютно, а починка после переноса описана только относительными
    # именами (штамп и отчёт лежат внутри портатива).
    if cfg.relative_paths:
        payload["relative_paths"] = cfg.relative_paths
    # Ключ входа переносится только для программ из IDENTITY_PROFILES.
    identity = identity_settings(cfg)
    if identity is not None:
        payload["identity"] = identity
    # Обновление внутри портатива: адрес установщика и следы родного апдейтера.
    update = update_settings(cfg)
    if update is not None:
        payload["update"] = update
    # Служебные порты: лончер перед стартом проверяет, что фоновый сервис
    # программы сможет привязать свой фиксированный порт, иначе программа
    # падает ещё до окна («Managed service port ... is already in use»).
    ports = service_port_settings(cfg)
    if ports:
        payload["service_ports"] = ports
    # Защита включена и для старых конфигов без этого блока; явные значения
    # позволяют отключить её для конкретного портатива.
    payload["browser_login"] = browser_login_settings(cfg)
    return json.dumps(payload, ensure_ascii=False, indent=2)
