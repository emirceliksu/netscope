"""Bulgu metnine göre düzeltme önerisi."""
from __future__ import annotations

import re

ADVICE: list[tuple[str, str]] = [
    (r"segmentasyon ihlali|bölgesinde", "Bölgeler arası güvenlik duvarı/ACL kurallarını 'varsayılan reddet' ilkesiyle gözden geçirin; cihaz yanlış VLAN'daysa taşıyın."),
    (r"MS17-010", "KB4012212/KB4012215 yamasını uygulayın, SMBv1'i devre dışı bırakın, 445'i segmentle sınırlayın."),
    (r"SMB imzalama", "GPO ile 'Microsoft network server: Digitally sign communications (always)' ayarını etkinleştirin."),
    (r"Telnet", "Telnet'i kapatıp SSH kullanın; cihaz desteklemiyorsa yönetim VLAN'ına taşıyın."),
    (r"Anonim FTP", "Anonim girişi kapatın, mümkünse FTP yerine SFTP kullanın."),
    (r"CVE-", "Üretici güncellemesini uygulayın. Mümkün değilse yönetim arayüzünü internet ve kullanıcı VLAN'larından erişilemez yapın."),
    (r"Eski (TLS|protokol)|SSL 3|TLS 1\.[01]", "Yalnızca TLS 1.2+ kabul edin, zayıf şifre paketlerini kapatın."),
    (r"sertifika", "Sertifikayı yenileyin ve otomatik yenileme (ACME/iç CA) kurun."),
    (r"VNC", "VNC'yi kapatın ya da yalnızca VPN içinden erişilebilir yapın."),
    (r"RDP", "RDP'yi VPN/ağ geçidi arkasına alın, NLA ve 2FA zorunlu kılın."),
    (r"rogue|envanterde olmayan", "Cihazı doğrulayın; yetkisizse switch portunu kapatın ve 802.1X/port security uygulayın."),
    (r"MAC adresi değişti|ARP", "Switch'te Dynamic ARP Inspection ve port security açın; şüpheli cihazı izole edin."),
    (r"TKIP", "WPA2-AES (CCMP) ya da WPA3'e geçin; eski cihazları ayrı bir izole ağa alın."),
    (r"WEP", "WPA3 ya da WPA2-Enterprise'a geçin; WEP cihazları ayrı bir izole ağa alın."),
    (r"evil twin", "AP'yi bulup devre dışı bırakın; WIDS/WIPS ve 802.1X sertifika doğrulaması kullanın."),
    (r"Şifresiz \(açık\)", "En az WPA2/WPA3 etkinleştirin; misafir ağı ayrı VLAN'da tutun."),
    (r"tünelleme", "Kaynak cihazı inceleyin; DNS'i yalnızca iç çözücüye zorlayın ve anormal sorguları loglayın."),
    (r"Port taraması", "Kaynak cihazı izole edin ve kime ait olduğunu doğrulayın; IDS uyarısı tanımlayın."),
    (r"Basic kimlik|açık metin", "Servisi TLS/HTTPS üzerinden sunun; açık metin parolaları değiştirin."),
    (r"rsync", "rsync'i SSH üzerinden çalıştırın ya da kimlik doğrulama ve IP kısıtı ekleyin."),
    (r"Veritabanı", "Portu güvenlik duvarında yalnızca uygulama sunucusuna açın."),
    (r"Yönetim|HTTP", "Yönetim arayüzünü ayrı yönetim VLAN'ına taşıyın ve HTTPS'e zorlayın."),
    (r"kanal", "2.4 GHz'de 1, 6 ya da 11 numaralı kanalları kullanın."),
]


def for_message(msg: str) -> str:
    for pattern, text in ADVICE:
        if re.search(pattern, msg, re.I):
            return text
    return "Servisin gerekliliğini doğrulayın; gerekmiyorsa kapatın."
