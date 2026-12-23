"""Avertissements d'impact (D5) : affichés avant toute opération qui modifie l'état, en CLI et dans le web."""

from __future__ import annotations

from . import ops

# opération → (impact, récupérable)
IMPACT: dict[str, tuple[str, bool]] = {
    "adb.install": ("une application sera installée sur l'appareil.", True),
    "adb.install_replace": ("l'application sera mise à jour (données gardées).", True),
    "adb.install_downgrade": ("l'application reviendra à une version plus ancienne ; données possiblement perdues.", False),
    "adb.uninstall_keep": ("l'application sera retirée, ses données gardées.", True),
    "adb.uninstall": ("l'application et ses données seront supprimées (non récupérable).", False),
    "adb.app_disable": ("l'app ne pourra plus s'ouvrir ; « app-enable » la réactive.", True),
    "adb.app_enable": ("l'app sera réactivée.", True),
    "adb.debloat_remove_safe": ("l'app sera retirée pour l'utilisateur (ses données sont effacées, l'APK d'usine reste) ; « debloat --restore » la rétablit.", True),
    "adb.debloat_remove_caution": ("app classée « prudence » : une fonction du téléphone peut cesser de marcher ; « debloat --restore » la rétablit.", True),
    "adb.debloat_remove_unsafe": ("app classée « dangereux » : le téléphone peut mal fonctionner ou ne plus démarrer correctement ; « debloat --restore » la rétablit si adb marche encore.", True),
    "adb.debloat_disable_safe": ("l'app sera désactivée ; « debloat --restore » la rétablit.", True),
    "adb.debloat_disable_caution": ("app classée « prudence » : une fonction du téléphone peut cesser de marcher ; « debloat --restore » la rétablit.", True),
    "adb.debloat_disable_unsafe": ("app classée « dangereux » : le téléphone peut mal fonctionner ou ne plus démarrer correctement ; « debloat --restore » la rétablit si adb marche encore.", True),
    "fastboot.oem_fb_mode": ("mode flash Motorola activé ou désactivé (étape du flashfile officiel).", True),
    "fastboot.flash": ("une partition est réécrite avec une image officielle ; une image incompatible peut rendre "
                       "le téléphone inutilisable.", False),
    "fastboot.erase": ("une partition est effacée (userdata : TOUTES les données du téléphone, non récupérables).", False),
    "fastboot.reboot": ("le téléphone redémarre.", True),
    "adb.reboot_bootloader": ("le téléphone redémarre en mode fastboot.", True),
    "adb.reboot_recovery": ("le téléphone redémarre en recovery, pour une réinitialisation d'usine faite par son "
                            "propriétaire (toutes les données effacées ; FRP demandera le compte Google).", False),
    "adb.app_force_stop": ("l'app sera fermée ; seul son cache est vidé (recréé par l'app), aucune donnée personnelle effacée.", True),
    "adb.app_clear_cache": ("l'app sera fermée ; seul son cache est vidé (recréé par l'app), aucune donnée personnelle effacée.", True),
    "adb.app_clear_ext_cache": ("l'app sera fermée ; seul son cache est vidé (recréé par l'app), aucune donnée personnelle effacée.", True),
    "su.app_clear_cache": ("l'app sera fermée ; seul son cache est vidé (recréé par l'app), aucune donnée personnelle effacée.", True),
    "adb.trim_caches": ("les caches de TOUTES les apps seront réduits par Android ; aucune donnée personnelle effacée, "
                        "les apps seront plus lentes au prochain lancement.", True),
    "adb.app_remove_for_user": ("app retirée pour l'utilisateur ; « app-restore-user » la rétablit.", True),
    "adb.apps_remove_user_god": ("apps cochées retirées pour l'utilisateur, leurs données effacées ; une app système "
                                 "reste sur la partition system et la page Bloatware la rétablit, une app "
                                 "utilisateur est désinstallée (non récupérable).", False),
    "adb.app_restore_for_user": ("l'app système sera rétablie pour l'utilisateur.", True),
    "adb.push": ("un fichier sera ajouté sur l'appareil.", True),
    "adb.push_overwrite": ("le fichier existant sera remplacé (non récupérable).", False),
    "adb.rm": ("le fichier sera supprimé (non récupérable).", False),
    "adb.rm_recursive": ("le dossier et tout son contenu seront supprimés (non récupérable).", False),
    "scrcpy.mirror": ("scrcpy copie un serveur temporaire dans /data/local/tmp ; l'écran sera visible sur le PC.", True),
    "scrcpy.control": ("le PC pourra agir sur l'appareil (touches, clics, presse-papiers).", True),
    "scrcpy.record": ("l'écran sera enregistré dans un fichier vidéo sur le PC.", True),
    "su.cp": ("fichier copié en root hors des zones (écrasement possible, non récupérable).", False),
    "su.rm": ("fichier supprimé en root (non récupérable).", False),
    "su.rm_recursive": ("dossier et contenu supprimés en root (non récupérable).", False),
    "adb.rm_staging": ("fichier temporaire de BernDroid supprimé de /data/local/tmp.", True),
    "adb.shell_free": ("commande non vérifiée par BernDroid : elle peut modifier ou endommager l'appareil.", False),
}

ZONE_READ = ("hors zone : fichiers système ; Android peut refuser la lecture sans root "
             "(niveau GOD, appareil lab ou owned).")
ZONE_WRITE = ("hors zone : écriture dans des fichiers système ; peut rendre l'appareil inutilisable, "
              "souvent refusée sans root (GOD + ULTRA, appareil lab ou owned ; confirmation par le chemin complet).")


def zone_warning(path: str | None, write: bool = False) -> str | None:
    """Avertissement si le chemin sort des zones ordinaires (None sinon ou si le chemin est invalide)."""
    from . import params as P
    try:
        P.remote_path(path, write=write)
    except P.OutsideZone:
        return ZONE_WRITE if write else ZONE_READ
    except P.InvalidParam:
        return None
    return None


CLIENT_NOTE = "appareil client : ses données seront visibles ou enregistrées."


def warning(op_name: str, client: bool = False) -> str | None:
    op = ops.REGISTRY.get(op_name)
    if op is None or not op.modifies_state:
        return None
    text, recoverable = IMPACT.get(op_name, ("l'appareil sera modifié.", False))
    if client and op_name.startswith("scrcpy."):
        text += " " + CLIENT_NOTE
    return text if recoverable else text + " Vérifie avant de confirmer."


def risk(op_name: str) -> str:
    """« lecture », « écriture » ou « destructif » (affiché sur chaque bouton du web)."""
    op = ops.REGISTRY[op_name]
    if op.destructive or op_name == "adb.shell_free":
        return "destructif"
    return "écriture" if op.modifies_state else "lecture"
