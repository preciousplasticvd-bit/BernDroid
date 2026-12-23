"""Registre des opérations et exécuteur (MASTER_BRIEF §4.5, décisions B-5 à B-7).

Toute commande envoyée à un appareil passe par `execute`. Les vérifications sont faites ici,
dans le moteur, jamais dans l'interface, dans cet ordre :

1. l'opération existe au registre ;
2. aucune étiquette interdite (protections non désactivables, B-7) ;
3. si elle n'est pas une simple identification : appareil enrôlé, non expiré, identité inchangée (B-5) ;
4. opération destructive, ou écriture non permise aux clients : jamais sur un appareil « client » (B-7) ;
5. niveau suffisant : NORMAL ou ADVANCED à la demande ; GOD et ULTRA seulement par la session
   privilégiée, et seulement pour l'appareil auquel elle est liée (B-6).

Puis, dans `execute` (D4) : paramètres typés valides (`params.py`), paquet critique jamais visé,
jeton de confirmation égal au nom visé pour une opération qui en exige une.

Chaque refus est écrit au journal d'audit.
"""

from __future__ import annotations

import hashlib
import os
import shlex
from dataclasses import dataclass, field

from . import params as P
from . import protections, tools
from .audit import AuditLog
from .levels import Level
from .registry import Kind, Registry


@dataclass(frozen=True)
class Operation:
    name: str
    tool: str                  # "adb" ou "fastboot"
    args: tuple[str, ...]      # arguments fixes, sans le numéro de série
    level: Level = Level.NORMAL
    identification: bool = False  # permise sur un appareil non enrôlé (B-5)
    modifies_state: bool = False
    destructive: bool = False
    needs_root: bool = False
    su: bool = False                 # args = commande lancée par « su -c » (root : Magisk, KernelSU)
    needs_bootloader: bool = False
    needs_device: bool = True  # ajoute « -s <série> »
    experimental: bool = False
    timeout: float = tools.DEFAULT_TIMEOUT
    tags: frozenset[str] = field(default_factory=frozenset)
    description: str = ""
    # Paramètre entier optionnel : (minimum, défaut, maximum). Remplace « {n} » dans args.
    count: tuple[int, int, int] | None = None
    # D4 : paramètres typés (noms de params.VALIDATORS, ou « files » : liste de fichiers locaux).
    params: tuple[str, ...] = ()
    client_allowed: bool = True      # False : refusée sur un appareil « client » (en plus des destructives)
    # Destructive mais permise sur « client » : retirer une app (user, 2026-12-16). Confirmation exigée.
    client_app_removal: bool = False
    confirm: str | None = None       # paramètre dont le nom doit être retapé pour confirmer
    protect_critical: bool = False   # refus si le paquet visé est critique (params.CRITICAL_PACKAGES)
    local: bool = False              # s'exécute sur le PC (aucun appareil, pas de registre)
    spawn: bool = False              # programme de longue durée (scrcpy) : execute renvoie le processus
    binary: bool = False             # sortie en octets (capture d'écran)


REGISTRY: dict[str, Operation] = {op.name: op for op in (
    Operation("adb.devices", "adb", ("devices", "-l"), needs_device=False, identification=True,
              description="Liste des appareils vus par adb"),
    Operation("adb.get_state", "adb", ("get-state",), identification=True,
              description="État adb d'un appareil"),
    Operation("adb.getprop", "adb", ("shell", "getprop"), identification=True,
              description="Propriétés système (lecture)"),
    Operation("fastboot.devices", "fastboot", ("devices", "-l"), needs_device=False, identification=True,
              description="Liste des appareils en mode fastboot"),
    Operation("fastboot.getvar_all", "fastboot", ("getvar", "all"), timeout=15, identification=True,
              description="Variables du bootloader (lecture)"),
    # --- D6 : fastboot et recovery officiels (B-7 : jamais de reverrouillage, ni FRP, ni antivol) ---
    Operation("fastboot.getvar", "fastboot", ("getvar", "{fbvar}"), params=("fbvar",), timeout=15,
              description="Une variable du bootloader (lecture)"),
    Operation("fastboot.oem_fb_mode", "fastboot", ("oem", "{oemvar}"), params=("oemvar",), level=Level.ULTRA,
              modifies_state=True, client_allowed=False, timeout=30,
              description="Mode flash Motorola (fb_mode_set / fb_mode_clear, étape du flashfile)"),
    Operation("fastboot.flash", "fastboot", ("flash", "{partition}", "{image}"), params=("partition", "image"),
              level=Level.ULTRA, modifies_state=True, destructive=True, confirm="partition",
              client_allowed=False, timeout=900, description="Écriture d'une image officielle vérifiée"),
    Operation("fastboot.erase", "fastboot", ("erase", "{partition}"), params=("partition",), level=Level.ULTRA,
              modifies_state=True, destructive=True, confirm="partition", client_allowed=False, timeout=300,
              description="Effacement d'une partition (étape du flashfile officiel)"),
    Operation("fastboot.reboot", "fastboot", ("reboot",), level=Level.ADVANCED, modifies_state=True, timeout=30,
              description="Redémarrage depuis fastboot"),
    Operation("adb.reboot_bootloader", "adb", ("reboot", "bootloader"), level=Level.ADVANCED,
              modifies_state=True, timeout=30, description="Redémarrage en mode fastboot"),
    Operation("adb.reboot_recovery", "adb", ("reboot", "recovery"), level=Level.ULTRA, modifies_state=True,
              client_allowed=False, timeout=30,
              description="Redémarrage en recovery officiel, pour la réinitialisation d'usine par le propriétaire"),
    Operation("adb.accounts", "adb", ("shell", "dumpsys", "account"), level=Level.ADVANCED,
              client_allowed=False, description="Comptes (seul le nombre de comptes Google est gardé)"),
    # --- D3 : diagnostics, lecture seule, appareil enrôlé ---
    Operation("adb.battery", "adb", ("shell", "dumpsys", "battery"), description="État de la batterie"),
    Operation("adb.thermal", "adb", ("shell", "dumpsys", "thermalservice"), description="Températures"),
    Operation("adb.storage", "adb", ("shell", "df", "-k", "/data", "/storage/emulated"),
              description="Occupation du stockage"),
    Operation("adb.memory", "adb", ("shell", "cat", "/proc/meminfo"), description="Mémoire"),
    Operation("adb.uptime", "adb", ("shell", "cat", "/proc/uptime"), description="Temps depuis le démarrage"),
    Operation("adb.cpu", "adb", ("shell", "cat", "/proc/cpuinfo"), description="Processeur"),
    Operation("adb.packages_all", "adb", ("shell", "pm", "list", "packages"), description="Applications (toutes)"),
    Operation("adb.packages_system", "adb", ("shell", "pm", "list", "packages", "-s"),
              description="Applications système"),
    Operation("adb.packages_user", "adb", ("shell", "pm", "list", "packages", "-3"),
              description="Applications installées par l'utilisateur"),
    Operation("adb.top", "adb", ("shell", "top", "-b", "-n", "1", "-m", "10"), timeout=15,
              description="Processus les plus gourmands"),
    Operation("adb.crashes", "adb", ("logcat", "-d", "-b", "crash"), level=Level.ADVANCED, timeout=30,
              description="Plantages récents (peut contenir des données personnelles)"),
    Operation("adb.logcat", "adb", ("logcat", "-d", "-t", "{n}"), level=Level.ADVANCED, timeout=60,
              count=(1, 5000, 50000),
              description="Journal système, N dernières lignes (données personnelles possibles)"),
    # --- D4 : applications ---
    Operation("adb.apps_list", "adb", ("shell", "pm", "list", "packages", "-i", "-U", "--show-versioncode"),
              timeout=30, description="Inventaire des applications (version, installateur, UID)"),
    Operation("adb.apps_list_system", "adb", ("shell", "pm", "list", "packages", "-s", "-i", "-U",
                                              "--show-versioncode"), timeout=30, description="Apps système"),
    Operation("adb.apps_list_user", "adb", ("shell", "pm", "list", "packages", "-3", "-i", "-U",
                                            "--show-versioncode"), timeout=30, description="Apps installées"),
    Operation("adb.apps_dump", "adb", ("shell", "dumpsys", "package", "packages"), timeout=60,
              description="Détails de toutes les apps (versions, dates)"),
    Operation("adb.device_time", "adb", ("shell", "date", "+%s"), timeout=15,
              description="Heure de l'appareil (secondes depuis 1970), pour vérifier son horloge"),
    Operation("adb.app_info", "adb", ("shell", "dumpsys", "package", "{pkg}"), params=("pkg",),
              timeout=30, description="Fiche d'une app : versions, dates, signature, permissions"),
    Operation("adb.app_path", "adb", ("shell", "pm", "path", "{pkg}"), params=("pkg",),
              description="Chemins des APK d'une app"),
    Operation("adb.diskstats", "adb", ("shell", "dumpsys", "diskstats"), timeout=60,
              description="Taille des apps (APK, données, cache) calculée par Android"),
    Operation("adb.apk_size", "adb", ("shell", "stat", "-c", "%s", "--", "{apk}"), params=("apk",),
              description="Taille d'un APK sur l'appareil"),
    Operation("adb.default_home", "adb", ("shell", "cmd", "package", "resolve-activity", "--brief",
                                          "-a", "android.intent.action.MAIN", "-c", "android.intent.category.HOME"),
              description="Lanceur par défaut"),
    Operation("adb.default_ime", "adb", ("shell", "settings", "get", "secure", "default_input_method"),
              description="Clavier actif"),
    # --- D6.5 : anti-virus manuel, collecte en lecture seule (utilisateur 0) ---
    Operation("adb.sec_accessibility", "adb", ("shell", "settings", "get", "secure",
                                               "enabled_accessibility_services"),
              description="Services d'accessibilité actifs"),
    Operation("adb.sec_notif_listeners", "adb", ("shell", "settings", "get", "secure",
                                                 "enabled_notification_listeners"),
              description="Apps qui lisent les notifications"),
    Operation("adb.sec_vpn_always_on", "adb", ("shell", "settings", "get", "secure", "always_on_vpn_app"),
              description="VPN permanent"),
    Operation("adb.sec_device_policy", "adb", ("shell", "dumpsys", "device_policy"), timeout=30,
              description="Administrateurs de l'appareil, propriétaire de l'appareil ou du profil"),
    Operation("adb.sec_roles", "adb", ("shell", "dumpsys", "role"), timeout=30,
              description="Rôles par défaut (SMS, téléphone, assistant, lanceur…)"),
    Operation("adb.idle_batterystats", "adb", ("shell", "dumpsys", "batterystats", "-c"), timeout=60,
              description="Compteurs d'activité par app (réveils, tâches, wakelocks, CPU) — lecture seule"),
    Operation("adb.idle_netstats", "adb", ("shell", "dumpsys", "netstats", "detail"), timeout=60,
              description="Données réseau par app (arrière-plan / premier plan, Wi-Fi / mobile)"),
    Operation("adb.idle_deviceidle", "adb", ("shell", "dumpsys", "deviceidle"), timeout=30,
              description="État de veille (Doze), écran, charge"),
    Operation("adb.sec_overlay", "adb", ("shell", "cmd", "appops", "query-op", "SYSTEM_ALERT_WINDOW", "allow"),
              description="Apps autorisées à s'afficher par-dessus les autres"),
    Operation("adb.sec_install_unknown", "adb", ("shell", "cmd", "appops", "query-op",
                                                 "REQUEST_INSTALL_PACKAGES", "allow"),
              description="Apps autorisées à installer des APK"),
    Operation("adb.sec_usage_stats", "adb", ("shell", "cmd", "appops", "query-op", "GET_USAGE_STATS", "allow"),
              description="Apps autorisées à voir l'utilisation des autres apps"),
    Operation("adb.sec_all_files", "adb", ("shell", "cmd", "appops", "query-op", "MANAGE_EXTERNAL_STORAGE",
                                           "allow"), description="Apps autorisées à lire tous les fichiers"),
    Operation("adb.sec_write_settings", "adb", ("shell", "cmd", "appops", "query-op", "WRITE_SETTINGS", "allow"),
              description="Apps autorisées à modifier les paramètres système"),
    Operation("adb.apk_sha256", "adb", ("shell", "sha256sum", "--", "{apk}"), params=("apk",),
              description="SHA-256 d'un APK sur l'appareil"),
    Operation("adb.apk_pull", "adb", ("pull", "{apk}", "{dest}"), params=("apk", "dest"),
              level=Level.ADVANCED, timeout=600, description="Extraction d'un APK (lisible sans root)"),
    Operation("local.apk_signature", "apksigner", ("verify", "--print-certs", "--verbose",
                                                    "--min-sdk-version", "24", "{local}"),
              params=("local",), needs_device=False, local=True, timeout=60,
              description="Signature et certificat d'un APK (sur le PC)"),
    Operation("adb.install", "adb", ("install-multiple", "{files}"), params=("files",),
              level=Level.ADVANCED, modifies_state=True, timeout=300, description="Installation d'APK"),
    Operation("adb.install_replace", "adb", ("install-multiple", "-r", "{files}"), params=("files",),
              level=Level.ADVANCED, modifies_state=True, client_allowed=False, timeout=300,
              description="Mise à jour (données gardées, même signature exigée par Android)"),
    Operation("adb.install_downgrade", "adb", ("install-multiple", "-r", "-d", "{files}"), params=("files",),
              level=Level.GOD, modifies_state=True, destructive=True, timeout=300,
              description="Retour à une version plus ancienne"),
    Operation("adb.uninstall_keep", "adb", ("shell", "pm", "uninstall", "-k", "{pkg}"), params=("pkg",),
              level=Level.ADVANCED, modifies_state=True, protect_critical=True,
              description="Désinstallation, données gardées"),
    Operation("adb.uninstall", "adb", ("uninstall", "{pkg}"), params=("pkg",), level=Level.ADVANCED,
              modifies_state=True, destructive=True, confirm="pkg", protect_critical=True,
              client_app_removal=True, description="Désinstallation (données de l'app perdues)"),
    Operation("adb.app_disable", "adb", ("shell", "pm", "disable-user", "--user", "0", "{pkg}"),
              params=("pkg",), level=Level.ADVANCED, modifies_state=True,
              confirm="pkg", protect_critical=True, description="Désactivation pour l'utilisateur"),
    Operation("adb.app_enable", "adb", ("shell", "pm", "enable", "--user", "0", "{pkg}"), params=("pkg",),
              level=Level.ADVANCED, modifies_state=True, description="Réactivation"),
    Operation("adb.app_remove_for_user", "adb", ("shell", "pm", "uninstall", "--user", "0", "{pkg}"),
              params=("pkg",), level=Level.ADVANCED, modifies_state=True, destructive=True, confirm="pkg",
              protect_critical=True, client_app_removal=True,
              description="App système retirée pour l'utilisateur (récupérable par install-existing)"),
    # Retrait groupé depuis la liste des apps (cases cochées) : réservé à une session GOD sur lab / owned.
    # « pm uninstall --user 0 » sans « -k » : seule forme acceptée partout pour les apps système (le « -k »
    # fait répondre DELETE_FAILED_INTERNAL_ERROR à certaines versions d'Android).
    Operation("adb.apps_remove_user_god", "adb", ("shell", "pm", "uninstall", "--user", "0", "{pkg}"),
              params=("pkg",), level=Level.GOD, modifies_state=True, destructive=True, confirm="pkg",
              protect_critical=True, client_allowed=False, timeout=60,
              description="Apps cochées retirées pour l'utilisateur (app système : install-existing la rétablit)"),
    # --- bloatware (liste android-debloat-list) : retrait réversible pour l'utilisateur 0 ---
    Operation("adb.packages_uninstalled", "adb", ("shell", "pm", "list", "packages", "-u"),
              description="Paquets, y compris ceux retirés pour l'utilisateur (données gardées)"),
    *[Operation(f"adb.debloat_{verb}_{lvl}", "adb",
                ("shell", "pm", "uninstall", "--user", "0", "{pkg}") if verb == "remove"
                else ("shell", "pm", "disable-user", "--user", "0", "{pkg}"),
                params=("pkg",), level=level, modifies_state=True, confirm="pkg", protect_critical=True,
                client_allowed=lvl == "safe", timeout=60,
                description=f"Bloatware « {label} » {'retiré pour l’utilisateur (install-existing le rétablit)' if verb == 'remove' else 'désactivé'}")
      for verb in ("remove", "disable")
      for lvl, level, label in (("safe", Level.ADVANCED, "sûr / remplacer"), ("caution", Level.GOD, "prudence"),
                                ("unsafe", Level.ULTRA, "dangereux"))],
    # --- cache d'une app (aucune donnée personnelle effacée) ---
    Operation("adb.pm_help", "adb", ("shell", "pm", "help"), description="Aide de pm (options disponibles)"),
    Operation("adb.app_force_stop", "adb", ("shell", "am", "force-stop", "{pkg}"), params=("pkg",),
              level=Level.ADVANCED, modifies_state=True, confirm="pkg", description="Fermeture forcée de l'app"),
    Operation("adb.app_clear_cache", "adb", ("shell", "pm", "clear", "--cache-only", "--user", "0", "{pkg}"),
              params=("pkg",), level=Level.ADVANCED, modifies_state=True, confirm="pkg", timeout=30,
              description="Cache de l'app vidé par Android (Android 16 : pm clear --cache-only ; données gardées)"),
    Operation("adb.app_clear_ext_cache", "adb", ("shell", "find", "{cache_ext}", "-mindepth", "1", "-delete"),
              params=("cache_ext",), level=Level.ADVANCED, modifies_state=True, confirm="cache_ext", timeout=900,
              description="Cache externe de l'app vidé (/sdcard/Android/data/PAQUET/cache)"),
    Operation("su.app_clear_cache", "adb", ("find", "{cache_all}", "-mindepth", "1", "-delete"),
              params=("cache_all",), su=True, needs_root=True, level=Level.GOD, modifies_state=True,
              confirm="cache_all", client_allowed=False, timeout=900,
              description="Caches internes et externe de l'app vidés (root)"),
    Operation("adb.trim_caches", "adb", ("shell", "pm", "trim-caches", "{free}"), params=("free",),
              level=Level.ADVANCED, modifies_state=True, confirm="free", timeout=300,
              description="Caches de TOUTES les apps réduits par Android jusqu'à libérer l'espace demandé"),
    Operation("adb.app_restore_for_user", "adb", ("shell", "cmd", "package", "install-existing", "--user", "0",
                                                  "{pkg}"), params=("pkg",), level=Level.ADVANCED,
              modifies_state=True, description="Rétablir une app système retirée"),
    # --- D5 : écran (scrcpy copie un serveur temporaire dans /data/local/tmp : pas une lecture) ---
    Operation("adb.screenshot", "adb", ("exec-out", "screencap", "-p"), binary=True, timeout=30,
              description="Capture d'écran (PNG)"),
    Operation("scrcpy.mirror", "scrcpy", ("--no-control", "{opts}"), params=("opts",), level=Level.ADVANCED,
              modifies_state=True, spawn=True, description="Miroir de l'écran, sans contrôle"),
    Operation("scrcpy.control", "scrcpy", ("{opts}",), params=("opts",), level=Level.ADVANCED,
              modifies_state=True, spawn=True, description="Miroir et contrôle clavier, souris, presse-papiers"),
    Operation("scrcpy.record", "scrcpy", ("--no-control", "{rec}", "{opts}"), params=("rec", "opts"),
              level=Level.ADVANCED, modifies_state=True, spawn=True, description="Enregistrement de l'écran"),
    # --- D5 : shell libre (non vérifiable par le moteur : jamais sur un appareil client) ---
    Operation("adb.shell_free", "adb", ("shell", "{cmd}"), params=("cmd",), level=Level.ADVANCED,
              modifies_state=True, client_allowed=False, confirm="cmd", timeout=120,
              description="Commande shell libre (non vérifiée, peut modifier l'appareil)"),
    # --- D4 : fichiers ---
    Operation("adb.ls", "adb", ("shell", "ls", "-laH", "--", "{path}"), params=("path",), description="Liste"),
    Operation("adb.stat", "adb", ("shell", "stat", "-L", "-c", "%n|%s|%Y|%F", "--", "{path}"), params=("path",),
              description="Type, taille, date d'un fichier"),
    Operation("adb.du", "adb", ("shell", "du", "-H", "-k", "-d", "1", "--", "{path}"), params=("path",),
              timeout=120, description="Occupation par dossier"),
    Operation("adb.sha256", "adb", ("shell", "sha256sum", "--", "{path}"), params=("path",), timeout=300,
              description="SHA-256 côté appareil"),
    Operation("adb.pull", "adb", ("pull", "-a", "{path}", "{dest}"), params=("path", "dest"),
              level=Level.ADVANCED, timeout=600, description="Copie vers le PC"),
    Operation("adb.push", "adb", ("push", "{local}", "{wpath}"), params=("local", "wpath"),
              level=Level.ADVANCED, modifies_state=True, timeout=600,
              description="Copie vers l'appareil (destination absente)"),
    Operation("adb.push_overwrite", "adb", ("push", "{local}", "{wpath}"), params=("local", "wpath"),
              level=Level.ADVANCED, modifies_state=True, destructive=True, confirm="wpath", timeout=600,
              description="Copie vers l'appareil en écrasant un fichier"),
    # --- root (B-8) : même commande, lancée par « su -c '…' » ; GOD (lecture) / GOD + ULTRA (écriture) ---
    Operation("su.id", "adb", ("id",), su=True, timeout=40, client_allowed=False,
              description="Détection du root : « su -c id » (Magisk demande l'accord sur l'écran)"),
    Operation("su.magisk_policies", "adb", ("magisk", "--sqlite", "SELECT uid,policy,until FROM policies"),
              su=True, needs_root=True, level=Level.GOD, client_allowed=False, timeout=40,
              description="D6.5 : apps à qui Magisk a accordé ou refusé le root (lecture de sa base)"),
    Operation("su.net_sockets", "adb", ("grep", "-H", ".", "/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp",
                                        "/proc/net/udp6"), su=True, needs_root=True, level=Level.GOD,
              client_allowed=False, timeout=30,
              description="Connexions ouvertes de toutes les apps, avec leur uid (lecture par su)"),
    Operation("su.ls", "adb", ("ls", "-laH", "--", "{path}"), params=("path",), su=True, needs_root=True,
              level=Level.GOD, client_allowed=False, timeout=40, description="Liste (root)"),
    Operation("su.stat", "adb", ("stat", "-L", "-c", "%n|%s|%Y|%F", "--", "{path}"), params=("path",), su=True,
              needs_root=True, level=Level.GOD, client_allowed=False, timeout=40, description="Fiche (root)"),
    Operation("su.du", "adb", ("du", "-H", "-k", "-d", "1", "--", "{path}"), params=("path",), su=True,
              needs_root=True, level=Level.GOD, client_allowed=False, timeout=180, description="Occupation (root)"),
    Operation("su.sha256", "adb", ("sha256sum", "--", "{path}"), params=("path",), su=True, needs_root=True,
              level=Level.GOD, client_allowed=False, timeout=300, description="SHA-256 (root)"),
    Operation("su.cat", "adb", ("cat", "--", "{path}"), params=("path",), su=True, binary=True, needs_root=True,
              level=Level.GOD, client_allowed=False, timeout=600, description="Copie vers le PC (root)"),
    Operation("su.cp", "adb", ("cp", "--", "{path}", "{wpath}"), params=("path", "wpath"), su=True,
              needs_root=True, level=Level.ULTRA, modifies_state=True, client_allowed=False, timeout=600,
              description="Copie depuis /data/local/tmp vers la destination (root)"),
    Operation("su.rm", "adb", ("rm", "--", "{wpath}"), params=("wpath",), su=True, needs_root=True,
              level=Level.ULTRA, modifies_state=True, destructive=True, confirm="wpath", client_allowed=False,
              description="Suppression d'un fichier (root)"),
    Operation("su.rm_recursive", "adb", ("rm", "-r", "--", "{wpath}"), params=("wpath",), su=True,
              needs_root=True, level=Level.ULTRA, modifies_state=True, destructive=True, confirm="wpath",
              client_allowed=False, description="Suppression d'un dossier (root)"),
    Operation("adb.rm_staging", "adb", ("shell", "rm", "-f", "--", "{stage}"), params=("stage",),
              level=Level.ADVANCED, modifies_state=True, client_allowed=False,
              description="Nettoyage du fichier temporaire de BernDroid dans /data/local/tmp"),
    Operation("adb.rm", "adb", ("shell", "rm", "--", "{wpath}"), params=("wpath",), level=Level.ADVANCED,
              modifies_state=True, destructive=True, confirm="wpath", description="Suppression d'un fichier"),
    Operation("adb.rm_recursive", "adb", ("shell", "rm", "-r", "--", "{wpath}"), params=("wpath",),
              level=Level.GOD, modifies_state=True, destructive=True, confirm="wpath",
              description="Suppression d'un dossier"),
)}
protections.check_registry(REGISTRY)


class OperationRefused(PermissionError):
    pass


def authorize(op_name: str, serial: str | None = None, *, level: Level = Level.NORMAL,
              registry: Registry | None = None, identity: dict | None = None,
              privileges=None, audit: AuditLog | None = None, actor: dict | None = None) -> Operation:
    """Vérifie tout sans rien lancer. Renvoie l'opération, ou lève OperationRefused."""
    def refuse(reason: str):
        _audit(audit, "refused", {"op": op_name, "serial": serial, "reason": reason, **(actor or {})})
        raise OperationRefused(f"{op_name} refusé : {reason}")

    op = REGISTRY.get(op_name)
    if op is None:
        refuse("opération absente du registre")
    try:
        protections.check_tags(op.name, op.tags)
    except protections.ForbiddenOperation as exc:
        refuse(str(exc))
    if op.needs_device and not serial:
        refuse("numéro de série obligatoire")
    entry = None
    if not op.identification and not op.local:
        if registry is None:
            refuse("registre d'appareils requis")
        entry, why = registry.check(serial, identity)
        if why:
            refuse(why)
        if op.destructive and entry.kind is Kind.CLIENT and not op.client_app_removal:
            refuse("opération destructive interdite sur un appareil client")
        if not op.client_allowed and entry.kind is Kind.CLIENT:
            refuse("opération interdite sur un appareil client")
    # Le niveau demandé ne peut pas dépasser ADVANCED : GOD et ULTRA viennent de la session.
    effective = min(level, Level.ADVANCED)
    if op.local:
        effective = max(effective, op.level)   # rien n'est envoyé à un appareil
    if privileges is not None and entry is not None:
        effective = max(effective, privileges.level_for(serial))
    if op.level > effective:
        refuse(f"niveau {op.level} requis, niveau effectif {effective}")
    return op


def _count(op: Operation, n: int | None, refuse) -> int | None:
    """Valide le paramètre entier d'une opération ; seul un entier borné est accepté."""
    if op.count is None:
        if n is not None:
            refuse("cette opération n'accepte pas de paramètre")
        return None
    lo, default, hi = op.count
    if n is None:
        return default
    if isinstance(n, bool) or not isinstance(n, int) or not lo <= n <= hi:
        refuse(f"paramètre hors bornes ({lo} à {hi})")
    return n


def _params(op: Operation, given: dict | None, refuse, *, read_anywhere: bool = False,
            write_anywhere: bool = False, outside: list | None = None) -> dict:
    given = dict(given or {})
    if set(given) != set(op.params):
        refuse(f"paramètres attendus : {', '.join(op.params) or 'aucun'}")
    out = {}
    try:
        for name in op.params:
            if name == "files":
                files = given[name]
                if isinstance(files, str) or not files:
                    raise P.InvalidParam("au moins un fichier APK")
                out[name] = [P.local_file(f) for f in files]
            else:
                try:
                    out[name] = P.VALIDATORS[name](given[name])
                except P.OutsideZone:
                    write = name == "wpath"
                    if name not in ("path", "wpath") or not (write_anywhere if write else read_anywhere):
                        raise
                    out[name] = P.remote_path(given[name], write=write, anywhere=True)
                    if outside is not None:
                        outside.append(name)
    except P.InvalidParam as exc:
        refuse(str(exc))
    return out


def _zone_rights(op: Operation, serial, level, registry, identity, privileges) -> tuple[bool, bool]:
    """Zones levées : lecture en GOD, écriture en GOD + ULTRA, et seulement sur lab / owned."""
    if registry is None or privileges is None or op.identification or op.local:
        return False, False
    entry, why = registry.check(serial, identity)
    if why or entry is None or entry.kind not in (Kind.LAB, Kind.OWNED):
        return False, False
    eff = privileges.level_for(serial)
    return eff >= Level.GOD, eff >= Level.ULTRA


def execute(op_name: str, serial: str | None = None, *, level: Level = Level.NORMAL,
            registry: Registry | None = None, identity: dict | None = None,
            privileges=None, audit: AuditLog | None = None, count: int | None = None,
            params: dict | None = None, confirm: str | None = None, actor: dict | None = None):
    """Renvoie un tools.Result, ou le processus lancé pour une opération « spawn ».

    actor : origine de la demande, notée dans l'audit (ex. {"via": "web", "user": "user"})."""
    op = authorize(op_name, serial, level=level, registry=registry, identity=identity,
                   privileges=privileges, audit=audit, actor=actor)

    def refuse(reason: str):
        _audit(audit, "refused", {"op": op_name, "serial": serial, "reason": reason, **(actor or {})})
        raise OperationRefused(f"{op_name} refusé : {reason}")

    n = _count(op, count, refuse)
    read_any, write_any = _zone_rights(op, serial, level, registry, identity, privileges)
    outside: list[str] = []
    values = _params(op, params, refuse, read_anywhere=read_any, write_anywhere=write_any, outside=outside)
    if op.protect_critical:
        _check_critical(op, serial, values["pkg"], refuse, registry, identity, privileges, audit)
    if op.confirm:
        expected = P.confirm_name(op.confirm, values[op.confirm])
        if confirm != expected:
            refuse(f"confirmation absente ou différente (taper exactement « {expected} »)")
    if n is not None:
        values["n"] = str(n)
    shell = op.args[:1] == ("shell",)
    fixed = [x for a in op.args for x in P.render(a, values, shell)]
    if op.su:   # deux niveaux : la commande pour su, puis cette commande pour le shell de l'appareil
        inner = " ".join(x for a in op.args for x in
                         (P.render(a, values, True) if a.startswith("{") else [shlex.quote(a)]))
        fixed = ["exec-out" if op.binary else "shell", "su", "-c", shlex.quote(inner)]
        shell = False
    if shell:   # adb rejoint les arguments : le shell de l'appareil les redécoupe (| ; $ …)
        fixed = ["shell"] + [x if a.startswith("{") else shlex.quote(x)
                             for a, x in zip(op.args[1:], fixed[1:])]
    if fixed[:1] == ["install-multiple"] and len(values.get("files", ())) == 1:
        fixed[0] = "install"                  # un seul APK : « adb install »
    args = (["-s", serial] if op.needs_device else []) + fixed
    if op.spawn:
        log = str(_spawn_log(serial))
        proc = tools.spawn(op.tool, args, log)
        data = {"op": op.name, "serial": serial, "level": op.level.name, "modifies_state": True,
                "pid": proc.pid, "args": fixed}
        _audit(audit, "op", {**data, **(actor or {})})
        return proc
    res = tools.run(op.tool, args, timeout=op.timeout, binary=op.binary)
    data = {"op": op.name, "serial": serial, "level": op.level.name,
            "modifies_state": op.modifies_state, "rc": res.returncode,
            "duration": round(res.duration, 3)}
    if n is not None:
        data["count"] = n
    if outside:
        data["hors_zone"] = True
    if op.su:
        data["via_su"] = True
    for k, v in values.items():   # noms et chemins seulement, jamais de contenu
        if k == "files":
            data["files"] = [os.path.basename(f) for f in v]
        elif k != "n":
            data[k] = v
    if op.name == "adb.shell_free":       # sortie résumée, jamais son contenu
        out = res.stdout if isinstance(res.stdout, str) else ""
        data["out_lines"] = len(out.splitlines())
        data["out_sha256"] = hashlib.sha256(out.encode()).hexdigest()
    elif op.binary and isinstance(res.stdout, bytes):
        data["out_bytes"] = len(res.stdout)
    _audit(audit, "op", {**data, **(actor or {})})
    return res


def _spawn_log(serial: str):
    from .audit import state_dir
    d = state_dir() / "screens"
    d.mkdir(parents=True, exist_ok=True)
    return d / ("".join(c for c in serial if c.isalnum()) + ".log")


def _check_critical(op, serial, pkg, refuse, registry, identity, privileges, audit) -> None:
    """Paquets critiques : liste fixe, plus le lanceur par défaut et le clavier actif lus sur l'appareil."""
    if pkg in P.CRITICAL_PACKAGES:
        refuse(f"{pkg} est un paquet critique (jamais désactivé ni retiré)")
    for name in ("adb.default_home", "adb.default_ime"):
        res = execute(name, serial, registry=registry, identity=identity, privileges=privileges, audit=audit)
        if not res.ok:
            refuse(f"impossible de vérifier le lanceur et le clavier ({name})")
        lines = [l.strip() for l in res.stdout.splitlines() if "/" in l]
        if lines and lines[-1].split("/", 1)[0] == pkg:
            refuse(f"{pkg} est le {'lanceur par défaut' if name == 'adb.default_home' else 'clavier actif'}")


def _audit(audit: AuditLog | None, event: str, data: dict) -> None:
    if audit is not None:
        audit.append(event, data)
