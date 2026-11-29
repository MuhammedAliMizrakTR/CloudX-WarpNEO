"""Ulke kodu / Cloudflare colo yardimcilari ve cikis dogrulamasi.

WARP cikis ulkesi dogrudan secilemez; trafigin Cloudflare agina girdigi
yer (en yakin anycast veri merkezi) cikis yerini belirler. Bu modul:

* ISO 3166-1 alpha-2 kodlarini dogrular (Turkce isimleriyle),
* ``cdn-cgi/trace`` ciktisini ayristirir,
* Cloudflare colo kodunu ulkeye cevirir,
* beklenen ulke ile gerceklesen cikisi karsilastirir.
"""

from __future__ import annotations

from typing import Dict, Tuple

# ISO 3166-1 alpha-2 -> Turkce ulke adi (yaygin kullanim tercihli liste)
COUNTRIES: Dict[str, str] = {
    "TR": "Turkiye", "DE": "Almanya", "NL": "Hollanda", "GB": "Birlesik Krallik",
    "FR": "Fransa", "IE": "Irlanda", "BE": "Belcika", "LU": "Luksemburg",
    "CH": "Isvicre", "AT": "Avusturya", "CZ": "Cekya", "PL": "Polonya",
    "SK": "Slovakya", "HU": "Macaristan", "RO": "Romanya", "BG": "Bulgaristan",
    "GR": "Yunanistan", "RS": "Sirbistan", "HR": "Hirvatistan", "SI": "Slovenya",
    "MK": "Kuzey Makedonya", "ME": "Karadag", "AL": "Arnavutluk", "BA": "Bosna",
    "MD": "Moldova", "UA": "Ukrayna", "RU": "Rusya", "BY": "Belarus",
    "LT": "Litvanya", "LV": "Letonya", "EE": "Estonya", "FI": "Finlandiya",
    "SE": "Iswec", "NO": "Norvec", "DK": "Danimarka", "IS": "Izlanda",
    "PT": "Portekiz", "ES": "Ispanya", "IT": "Italya", "MT": "Malta",
    "CY": "Kibris", "IL": "Israil", "PS": "Filistin", "LB": "Lubnan",
    "JO": "Urdun", "SA": "Suudi Arabistan", "AE": "BAE", "QA": "Katar",
    "KW": "Kuveyt", "BH": "Bahreyn", "OM": "Umman", "YE": "Yemen",
    "IQ": "Irak", "IR": "Iran", "SY": "Suriye", "EG": "Misir",
    "LY": "Libya", "TN": "Tunus", "DZ": "Cezayir", "MA": "Fas",
    "SD": "Sudan", "ET": "Etiyopya", "KE": "Kenya", "TZ": "Tanzanya",
    "UG": "Uganda", "NG": "Nijerya", "GH": "Gana", "SN": "Senegal",
    "CI": "Fildisi Sahili", "CM": "Kamerun", "ZA": "Guney Afrika",
    "US": "ABD", "CA": "Kanada", "MX": "Meksika", "GT": "Guatemala",
    "PA": "Panama", "BS": "Bahamalar", "DO": "Dominik Cumhuriyeti",
    "PR": "Porto Riko", "JM": "Jamaika", "TT": "Trinidad ve Tobago",
    "CO": "Kolombiya", "VE": "Venezuela", "EC": "Ekvador", "PE": "Peru",
    "BR": "Brezilya", "CL": "Sili", "AR": "Arjantin", "UY": "Uruguay",
    "PY": "Paraguay", "BO": "Bolivya", "CR": "Kosta Rika",
    "JP": "Japonya", "KR": "Guney Kore", "CN": "Cin", "HK": "Hong Kong",
    "TW": "Tayvan", "MO": "Makao", "MN": "Mogolistan", "SG": "Singapur",
    "MY": "Malezya", "TH": "Tayland", "VN": "Vietnam", "KH": "Kamboçya",
    "LA": "Laos", "MM": "Myanmar", "BD": "Banglades", "IN": "Hindistan",
    "PK": "Pakistan", "LK": "Sri Lanka", "NP": "Nep", "BT": "Butan",
    "MV": "Maldivler", "KZ": "Kazakistan", "UZ": "Ozbekistan",
    "KG": "Kirgizistan", "TJ": "Tacikistan", "TM": "Turkmenistan",
    "AZ": "Azerbaycan", "GE": "Gurcistan", "AM": "Ermenistan",
    "AF": "Afganistan", "AU": "Avustralya", "NZ": "Yeni Zelanda",
    "FJ": "Fiji", "PG": "Papua Yeni Gine", "ID": "Endonezya",
    "PH": "Filipinler", "BN": "Brunei", "TL": "Dogu Timor",
}

# Cloudflare colo kodu -> (ulke, sehr)
# Cloudflare'un veri merkez kodlari cogunlukla IATA havalimani kodlaridir.
COLO_LOCATIONS: Dict[str, Tuple[str, str]] = {
    # Avrupa
    "AMS": ("NL", "Amsterdam"), "RTM": ("NL", "Rotterdam"),
    "FRA": ("DE", "Frankfurt"), "MUC": ("DE", "Munih"), "BER": ("DE", "Berlin"),
    "DUS": ("DE", "Dusseldorf"), "HAM": ("DE", "Hamburg"), "STR": ("DE", "Stuttgart"),
    "NUE": ("DE", "Nurnberg"), "LEJ": ("DE", "Leipzig"),
    "CDG": ("FR", "Paris"), "MRS": ("FR", "Marsilya"), "LYS": ("FR", "Lyon"),
    "LHR": ("GB", "Londra"), "MAN": ("GB", "Manchester"), "LGW": ("GB", "Londra"),
    "EDI": ("GB", "Edinburgh"), "BHX": ("GB", "Birmingham"),
    "DUB": ("IE", "Dublin"), "SNN": ("IE", "Shannon"),
    "BRU": ("BE", "Bruksel"), "ANR": ("BE", "Antwerp"),
    "LUX": ("LU", "Luksemburg"), "CRL": ("BE", "Charleroi"),
    "ZRH": ("CH", "Zurih"), "GVA": ("CH", "Cenevre"), "BSL": ("CH", "Basel"),
    "VIE": ("AT", "Viyana"), "GRZ": ("AT", "Graz"), "LNZ": ("AT", "Linz"),
    "PRG": ("CZ", "Prag"), "BRQ": ("CZ", "Brno"),
    "WAW": ("PL", "Varsova"), "KRK": ("PL", "Krakow"), "WRO": ("PL", "Wroclaw"),
    "GDN": ("PL", "Gdansk"), "POZ": ("PL", "Poznan"),
    "BTS": ("SK", "Bratislava"), "KSC": ("SK", "Kosice"),
    "BUD": ("HU", "Budapeste"), "DEB": ("HU", "Debrecen"),
    "OTP": ("RO", "Bukres"), "CLJ": ("RO", "Kolozvar"),
    "SOF": ("BG", "Sofya"), "VAR": ("BG", "Varna"),
    "BEG": ("RS", "Belgrad"), "INI": ("RS", "Nis"),
    "ZAG": ("HR", "Zagreb"), "SPU": ("HR", "Split"),
    "LJU": ("SI", "Ljubljana"), "TGD": ("ME", "Podgorica"),
    "SKP": ("MK", "Uskup"), "TIA": ("AL", "Tirana"),
    "SAR": ("BA", "Saraybosna"), "KIV": ("MD", "Kisinev"),
    "SVO": ("RU", "Moskova"), "LED": ("RU", "St. Petersburg"),
    "KBP": ("UA", "Kiev"), "IEV": ("UA", "Kiev"),
    "MSQ": ("BY", "Minsk"),
    "VNO": ("LT", "Vilnius"), "RIX": ("LV", "Riga"), "TLL": ("EE", "Tallinn"),
    "HEL": ("FI", "Helsinki"), "TMP": ("FI", "Tampere"),
    "ARN": ("SE", "Stockholm"), "GOT": ("SE", "Goteborg"),
    "OSL": ("NO", "Oslo"), "BGO": ("NO", "Bergen"), "TRD": ("NO", "Trondheim"),
    "CPH": ("DK", "Kopenhag"), "AAL": ("DK", "Aalborg"),
    "KEF": ("IS", "Reykjavik"), "RKV": ("IS", "Reykjavik"),
    "LIS": ("PT", "Lizbon"), "OPO": ("PT", "Porto"),
    "MAD": ("ES", "Madrid"), "BCN": ("ES", "Barselona"), "AGP": ("ES", "Malaga"),
    "VLC": ("ES", "Valensiya"), "SVQ": ("ES", "Sevilla"), "BIO": ("ES", "Bilbao"),
    "MXP": ("IT", "Milano"), "LIN": ("IT", "Milano"), "FCO": ("IT", "Roma"),
    "VCE": ("IT", "Venedik"), "NAP": ("IT", "Napoli"), "BLQ": ("IT", "Bologna"),
    "MLA": ("MT", "Malta"), "LCA": ("CY", "Larnaka"),
    "LCA2": ("CY", "Larnaka"), "PFO": ("CY", "Pafos"),
    # Ortadogu / Kafkaslar
    "IST": ("TR", "Istanbul"), "SAW": ("TR", "Istanbul"),
    "ESB": ("TR", "Ankara"), "AYT": ("TR", "Antalya"), "ADB": ("TR", "Izmir"),
    "ASR": ("TR", "Kayseri"), "TZX": ("TR", "Trabzon"),
    "TLV": ("IL", "Tel Aviv"), "SDV": ("IL", "Tel Aviv"),
    "AMM": ("JO", "Amman"), "BEY": ("LB", "Beyrut"),
    "DMM": ("SA", "Dammam"), "RUH": ("SA", "Riyad"), "JED": ("SA", "Cidde"),
    "DXB": ("AE", "Dubai"), "AUH": ("AE", "Abu Dabi"), "SHJ": ("AE", "Sharjah"),
    "DOH": ("QA", "Doha"), "KWI": ("KW", "Kuveyt"), "MCT": ("OM", "Maskat"),
    "BAH": ("BH", "Bahreyn"), "GYD": ("AZ", "Baku"), "TBS": ("GE", "Tiflis"),
    "EVN": ("AM", "Erivan"), "EVN2": ("AM", "Erivan"),
    "CAI": ("EG", "Kahire"), "HBE": ("EG", "Iskenderiye"),
    # Afrika
    "LOS": ("NG", "Lagos"), "ABV": ("NG", "Abuja"), "ACC": ("GH", "Accra"),
    "DKR": ("SN", "Dakar"), "ABJ": ("CI", "Abidjan"), "NSI": ("CM", "Yaounde"),
    "NBO": ("KE", "Nairobi"), "DAR": ("TZ", "Darüsselam"),
    "JNB": ("ZA", "Johannesburg"), "CPT": ("ZA", "Cape Town"),
    "DUR": ("ZA", "Durban"), "CMN": ("MA", "Kazablanka"),
    "RBA": ("MA", "Rabat"), "TUN": ("TN", "Tunus"), "ALG": ("DZ", "Cezayir"),
    # Kuzey Amerika
    "IAD": ("US", "Ashburn"), "EWR": ("US", "Newark"), "JFK": ("US", "New York"),
    "LGA": ("US", "New York"), "BOS": ("US", "Boston"), "ORD": ("US", "Chicago"),
    "DFW": ("US", "Dallas"), "IAH": ("US", "Houston"), "DEN": ("US", "Denver"),
    "LAX": ("US", "Los Angeles"), "SJC": ("US", "San Jose"),
    "SFO": ("US", "San Francisco"), "SEA": ("US", "Seattle"),
    "MIA": ("US", "Miami"), "ATL": ("US", "Atlanta"), "MSP": ("US", "Minneapolis"),
    "PHX": ("US", "Phoenix"), "SLC": ("US", "Salt Lake City"),
    "YYZ": ("CA", "Toronto"), "YUL": ("CA", "Montreal"),
    "YVR": ("CA", "Vancouver"), "YYC": ("CA", "Calgary"),
    "MEX": ("MX", "Mexico City"), "QRO": ("MX", "Queretaro"),
    "GDL": ("MX", "Guadalajara"), "PTY": ("PA", "Panama"),
    "SJU": ("PR", "San Juan"), "GUA": ("GT", "Guatemala"),
    # Guney Amerika
    "GRU": ("BR", "Sao Paulo"), "GIG": ("BR", "Rio de Janeiro"),
    "EZE": ("AR", "Buenos Aires"), "SCL": ("CL", "Santiago"),
    "LIM": ("PE", "Lima"), "BOG": ("CO", "Bogota"), "UIO": ("EC", "Quito"),
    "CCS": ("VE", "Caracas"), "MVD": ("UY", "Montevideo"),
    "ASU": ("PY", "Asuncion"), "MIA2": ("US", "Miami"),
    # Asya / Pasifik
    "NRT": ("JP", "Tokyo"), "HND": ("JP", "Tokyo"), "KIX": ("JP", "Osaka"),
    "ITM": ("JP", "Osaka"), "CTS": ("JP", "Sapporo"), "FUK": ("JP", "Fukuoka"),
    "ICN": ("KR", "Seul"), "GMP": ("KR", "Seul"),
    "PVG": ("CN", "Sanghay"), "PEK": ("CN", "Pekin"), "CAN": ("CN", "Guangzhou"),
    "SZX": ("CN", "Shenzhen"), "HKG": ("HK", "Hong Kong"),
    "TPE": ("TW", "Taipei"), "KHH": ("TW", "Kaohsiung"),
    "SIN": ("SG", "Singapur"), "KUL": ("MY", "Kuala Lumpur"),
    "PEN": ("MY", "Penang"), "BKK": ("TH", "Bangkok"),
    "HAN": ("VN", "Hanoi"), "SGN": ("VN", "Ho Chi Minh"),
    "CGK": ("ID", "Cakarta"), "MNL": ("PH", "Manila"),
    "BOM": ("IN", "Mumbai"), "DEL": ("IN", "Delhi"), "MAA": ("IN", "Chennai"),
    "BLR": ("IN", "Bangalore"), "CCU": ("IN", "Kolkata"), "HYD": ("IN", "Haidarabad"),
    "KHI": ("PK", "Karachi"), "LHE": ("PK", "Lahore"), "ISB": ("PK", "Islamabad"),
    "DAC": ("BD", "Dakka"), "CMB": ("LK", "Kolombo"), "MLE": ("MV", "Male"),
    "TAS": ("UZ", "Taskent"), "ALA": ("KZ", "Almatı"), "NQZ": ("KZ", "Astana"),
    "FRU": ("KG", "Biskek"), "DYU": ("TJ", "Dusanbe"), "ASB": ("TM", "Asgabat"),
    "KTM": ("NP", "Katmandu"), "ULN": ("MN", "Ulan Batur"),
    "SYD": ("AU", "Sydney"), "MEL": ("AU", "Melbourne"), "BNE": ("AU", "Brisbane"),
    "PER": ("AU", "Perth"), "ADL": ("AU", "Adelaide"), "CBR": ("AU", "Canberra"),
    "AKL": ("NZ", "Auckland"), "WLG": ("NZ", "Wellington"),
    "CHC": ("NZ", "Christchurch"), "SUV": ("FJ", "Suva"),
    "PNH": ("KH", "Phnom Penh"), "VTE": ("LA", "Vientiane"),
    "RGN": ("MM", "Yangon"), "BWN": ("BN", "Bandar Seri Begawan"),
    "DPS": ("ID", "Bali"),
}


# ISO 3166-1 alpha-2 -> Ingilizce ulke adi (abonelik adlarinda sik kullanilir)
COUNTRIES_EN: Dict[str, str] = {
    "TR": "Turkey", "DE": "Germany", "NL": "Netherlands",
    "GB": "United Kingdom", "UK": "United Kingdom", "FR": "France",
    "IE": "Ireland", "BE": "Belgium", "LU": "Luxembourg", "CH": "Switzerland",
    "AT": "Austria", "CZ": "Czechia", "CZ": "Czech Republic", "PL": "Poland",
    "SK": "Slovakia", "HU": "Hungary", "RO": "Romania", "BG": "Bulgaria",
    "GR": "Greece", "RS": "Serbia", "HR": "Croatia", "SI": "Slovenia",
    "MK": "North Macedonia", "ME": "Montenegro", "AL": "Albania",
    "BA": "Bosnia", "MD": "Moldova", "UA": "Ukraine", "RU": "Russia",
    "BY": "Belarus", "LT": "Lithuania", "LV": "Latvia", "EE": "Estonia",
    "FI": "Finland", "SE": "Sweden", "NO": "Norway", "DK": "Denmark",
    "IS": "Iceland", "PT": "Portugal", "ES": "Spain", "IT": "Italy",
    "MT": "Malta", "CY": "Cyprus", "IL": "Israel", "PS": "Palestine",
    "LB": "Lebanon", "JO": "Jordan", "SA": "Saudi Arabia", "AE": "UAE",
    "QA": "Qatar", "KW": "Kuwait", "BH": "Bahrain", "OM": "Oman",
    "YE": "Yemen", "IQ": "Iraq", "IR": "Iran", "SY": "Syria", "EG": "Egypt",
    "LY": "Libya", "TN": "Tunisia", "DZ": "Algeria", "MA": "Morocco",
    "SD": "Sudan", "ET": "Ethiopia", "KE": "Kenya", "TZ": "Tanzania",
    "UG": "Uganda", "NG": "Nigeria", "GH": "Ghana", "SN": "Senegal",
    "CI": "Ivory Coast", "CM": "Cameroon", "ZA": "South Africa",
    "US": "United States", "USA": "United States", "CA": "Canada",
    "MX": "Mexico", "GT": "Guatemala", "PA": "Panama", "BS": "Bahamas",
    "DO": "Dominican Republic", "PR": "Puerto Rico", "JM": "Jamaica",
    "TT": "Trinidad", "CO": "Colombia", "VE": "Venezuela", "EC": "Ecuador",
    "PE": "Peru", "BR": "Brazil", "CL": "Chile", "AR": "Argentina",
    "UY": "Uruguay", "PY": "Paraguay", "BO": "Bolivia", "CR": "Costa Rica",
    "JP": "Japan", "KR": "South Korea", "Korea": "South Korea",
    "CN": "China", "HK": "Hong Kong", "TW": "Taiwan", "MO": "Macau",
    "MN": "Mongolia", "SG": "Singapore", "MY": "Malaysia", "TH": "Thailand",
    "VN": "Vietnam", "KH": "Cambodia", "LA": "Laos", "MM": "Myanmar",
    "BD": "Bangladesh", "IN": "India", "PK": "Pakistan", "LK": "Sri Lanka",
    "NP": "Nepal", "BT": "Bhutan", "MV": "Maldives", "KZ": "Kazakhstan",
    "UZ": "Uzbekistan", "KG": "Kyrgyzstan", "TJ": "Tajikistan",
    "TM": "Turkmenistan", "AZ": "Azerbaijan", "GE": "Georgia",
    "AM": "Armenia", "AF": "Afghanistan", "AU": "Australia",
    "NZ": "New Zealand", "FJ": "Fiji", "PG": "Papua", "ID": "Indonesia",
    "PH": "Philippines", "BN": "Brunei", "TL": "Timor",
}

# Turkce + Ingilizce ad -> kod (abonelik adi tahmini icin)
COUNTRY_WORD_INDEX: Dict[str, str] = {}
for _code, _name in COUNTRIES.items():
    COUNTRY_WORD_INDEX.setdefault(_name.upper(), _code)
for _code, _name in COUNTRIES_EN.items():
    COUNTRY_WORD_INDEX.setdefault(_name.upper(), _code)


def normalize_country(code: str) -> Tuple[str, str, bool]:
    """'de' / 'DE' -> ('DE', 'Almanya', bilinen_mi)."""
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return "", "", False
    name = COUNTRIES.get(code, "")
    return code, (name or "bilinmeyen ulke (%s)" % code), bool(name)


def is_valid_country(code: str) -> bool:
    code = (code or "").strip().upper()
    return len(code) == 2 and code.isalpha()


def colo_country(colo: str) -> str:
    """Cloudflare colo kodundan ulke kodu ('FRA' -> 'DE')."""
    entry = COLO_LOCATIONS.get((colo or "").strip().upper())
    return entry[0] if entry else ""


def colo_city(colo: str) -> str:
    entry = COLO_LOCATIONS.get((colo or "").strip().upper())
    return entry[1] if entry else ""


def colo_label(colo: str) -> str:
    code = colo_country(colo)
    if not code:
        return colo
    city = colo_city(colo)
    return "%s / %s%s" % (colo, city, (" (%s)" % code) if code else "")


def parse_trace(text: str) -> Dict[str, str]:
    """``cdn-cgi/trace`` metnini ayristir."""
    out: Dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if "=" in line:
            key, _, value = line.partition("=")
            out[key.strip()] = value.strip()
    return out


def verify_exit(trace: Dict[str, str], expected_country: str) -> Tuple[bool, str]:
    """Beklenen ulke ile gercek cikis ulkesini karsilastir."""
    expected = (expected_country or "").strip().upper()
    if not expected:
        return True, ""
    colo = trace.get("colo", "")
    country = colo_country(colo)
    loc = (trace.get("loc") or "").upper()
    warp = trace.get("warp", "")

    if country and country == expected:
        return True, "cikis dogrulandi: %s (%s)" % (colo, country)
    if loc and loc == expected:
        return True, "cikis dogrulandi: loc=%s colo=%s" % (loc, colo)
    if country:
        return False, ("cikis %s ulkesinden yapiliyor (%s), beklenen %s (%s)"
                       % (country, colo, expected,
                          COUNTRIES.get(expected, "?")))
    if loc:
        return False, ("cikis %s ulkesinden yapiliyor, beklenen %s (%s)"
                       % (loc, expected, COUNTRIES.get(expected, "?")))
    return False, ("cikis ulkesi dogrulanamadi (warp=%s, colo=%s)"
                   % (warp or "?", colo or "?"))


def describe_exit(trace: Dict[str, str]) -> str:
    """Trace ciktisini tek satir ozetine cevir."""
    if not trace:
        return "trace alinamadi"
    colo = trace.get("colo", "?")
    bits = ["colo=%s" % colo]
    if colo_country(colo):
        bits.append("ulke=%s" % colo_country(colo))
    if trace.get("loc"):
        bits.append("loc=%s" % trace["loc"])
    if trace.get("ip"):
        bits.append("ip=%s" % trace["ip"])
    if trace.get("warp"):
        bits.append("warp=%s" % trace["warp"])
    if trace.get("gateway"):
        bits.append("gateway=%s" % trace["gateway"])
    return ", ".join(bits)


def popular_exit_countries() -> list:
    """Cikis ulkesi seciminde one cikan ulkeler."""
    order = ["DE", "NL", "FR", "GB", "IE", "US", "CA", "SE", "FI", "CH",
             "AT", "CZ", "PL", "RO", "BG", "GR", "IT", "ES", "PT", "TR",
             "AE", "IL", "IN", "SG", "JP", "KR", "AU", "BR", "MX", "ZA"]
    return [c for c in order if c in COUNTRIES]
