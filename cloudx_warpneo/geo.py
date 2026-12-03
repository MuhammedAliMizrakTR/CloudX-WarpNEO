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
# Abonelik adlarinda sikca gorulen Cince ulke adlari. GitHub'daki ucretsiz
# v2ray/proxy listelerinin cogu Cince paylasimcilardan geliyor
# (mibei77, V2CROSS vb.); bu adlar olmadan ulke secimi calismaz.
COUNTRIES_ZH: Dict[str, str] = {
    "CN": "\u4e2d\u56fd", "HK": "\u9999\u6e2f", "TW": "\u53f0\u6e7e",
    "US": "\u7f8e\u56fd", "JP": "\u65e5\u672c", "KR": "\u97e9\u56fd",
    "SG": "\u65b0\u52a0\u5761", "MY": "\u9a6c\u6765\u897f\u4e9a",
    "TH": "\u6cf0\u56fd", "VN": "\u8d8a\u5357", "ID": "\u5370\u5ea6\u5c3c\u897f\u4e9a",
    "PH": "\u83f2\u5f8b\u5bbe", "IN": "\u5370\u5ea6", "PK": "\u5df4\u57fa\u65af\u5766",
    "BD": "\u5b5f\u52a0\u62c9\u56fd", "KZ": "\u54c8\u8428\u514b\u65af\u5766",
    "DE": "\u5fb7\u56fd", "FR": "\u6cd5\u56fd", "GB": "\u82f1\u56fd",
    "NL": "\u8377\u5170", "BE": "\u6bd4\u5229\u65f6", "CH": "\u745e\u58eb",
    "AT": "\u5965\u5730\u5229", "IT": "\u610f\u5927\u5229", "ES": "\u897f\u73ed\u7259",
    "PT": "\u8461\u8404\u7259", "SE": "\u745e\u5178", "NO": "\u632a\u5a01",
    "FI": "\u82ac\u5170", "DK": "\u4e39\u9ea6", "IS": "\u51b0\u5c9b",
    "IE": "\u7231\u5c14\u5170", "PL": "\u6ce2\u5170", "CZ": "\u6377\u514b",
    "SK": "\u65af\u6d1b\u4f10\u514b", "HU": "\u5308\u7259\u5229", "RO": "\u7f57\u9a6c\u5c3c\u4e9a",
    "BG": "\u4fdd\u52a0\u5229\u4e9a", "GR": "\u5e0c\u814a", "HR": "\u514b\u7f57\u5730\u4e9a",
    "RS": "\u585e\u5c14\u7ef4\u4e9a", "SI": "\u65af\u6d1b\u6587\u5c3c\u4e9a",
    "UA": "\u4e4c\u514b\u5170", "RU": "\u4fc4\u7f57\u65af", "BY": "\u767d\u4fc4\u7f57\u65af",
    "LT": "\u7acb\u9676\u5b9b", "LV": "\u62c9\u8131\u7ef4\u4e9a", "EE": "\u7231\u6c99\u5c3c\u4e9a",
    "LU": "\u5362\u68ee\u5821", "MD": "\u6469\u5c14\u591a\u74e6", "CY": "\u585e\u6d66\u8def\u65af",
    "MT": "\u9a6c\u8033\u4ed6", "TR": "\u571f\u8033\u5176", "IL": "\u4ee5\u8272\u5217",
    "AE": "\u963f\u8054\u914b", "SA": "\u6c99\u7279\u963f\u62c9\u4f2f",
    "QA": "\u5361\u5854\u5c14", "KW": "\u79d1\u5a01\u7279", "BH": "\u5df4\u6797",
    "OM": "\u963f\u66fc", "JO": "\u7ea6\u65e6", "LB": "\u9ece\u5df4\u5ae9",
    "IQ": "\u4f0a\u62c9\u514b", "IR": "\u4f0a\u6717", "EG": "\u57c3\u53ca",
    "MA": "\u6469\u6d1b\u54e5", "DZ": "\u963f\u5c14\u53ca\u5229\u4e9a",
    "TN": "\u7a81\u5c3c\u65af", "KE": "\u80af\u5c3c\u4e9a", "NG": "\u5c3c\u65e5\u5229\u4e9a",
    "GH": "\u52a0\u7eb3", "ZA": "\u5357\u975e", "TZ": "\u5766\u6851\u5c3c\u4e9a",
    "UG": "\u4e4c\u5e72\u8fbe", "MU": "\u6bdb\u91cc\u6c42\u65af", "SC": "\u585e\u820c\u5c14",
    "MG": "\u9a6c\u8fbe\u52a0\u65af\u52a0", "MZ": "\u83ab\u6851\u6bd4\u514b",
    "CA": "\u52a0\u62ff\u5927", "MX": "\u58a8\u897f\u54e5", "US2": "",
    "BR": "\u5df4\u897f", "AR": "\u963f\u6839\u5ef7", "CL": "\u667a\u5229",
    "CO": "\u54e5\u4f26\u6bd4\u4e9a", "PE": "\u79d8\u9c81", "VE": "\u59d4\u5185\u745e\u62c9",
    "AU": "\u6fb3\u5927\u5229\u4e9a", "NZ": "\u65b0\u897f\u5170",
    "FJ": "\u6590\u6d4e", "PG": "\u5df4\u5e03\u4e9a\u65b0\u51e0\u5185\u4e9a",
}
COUNTRIES_ZH.pop("US2", None)

# Cince kisaltmalar / takma adlar: abonelik adlarinda sikca
# "阿拉伯" (Arap -> Suudi Arabistan), "南韩" (Guney Kore) gibi
# kisa bicimler gorulur. Anahtar: Cince ad, deger: ISO kodu.
COUNTRIES_ZH_ALIASES: Dict[str, str] = {
    "阿拉伯": "SA", "南韩": "KR", "北韩": "KP",
    "英格兰": "GB", "苏格兰": "GB", "威尔士": "GB",
    "北爱尔兰": "GB", "大不列颠": "GB",
    "越南": "VN", "老挞": "LA", "漢城": "KR",
    "塞舌尔": "SC", "留尼汪": "RE", "法属圭亚那": "GF",
    "波多黎各": "PR", "英属维京群岛": "VG",
    "美属萨摩亚": "AS", "关岛": "GU", "新喀里多尼亚": "NC",
}

COUNTRY_WORD_INDEX: Dict[str, str] = {}
for _code, _name in COUNTRIES.items():
    COUNTRY_WORD_INDEX.setdefault(_name.upper(), _code)
for _code, _name in COUNTRIES_EN.items():
    COUNTRY_WORD_INDEX.setdefault(_name.upper(), _code)
for _code, _name in COUNTRIES_ZH.items():
    COUNTRY_WORD_INDEX.setdefault(_name, _code)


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
