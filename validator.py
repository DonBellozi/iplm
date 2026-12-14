import ipaddress as ip
import re


def parse(value):
    value = value.strip()
    if '%' in value:
        raise ValueError('Идентификатор зоны IPv6 недопустим в IP-списке')
    if '-' in value:
        a, b = (ip.ip_address(x.strip()) for x in value.split('-', 1))
        if a.version != b.version or int(a) > int(b):
            raise ValueError('Некорректный диапазон')
        return f'{a}-{b}', list(ip.summarize_address_range(a, b))
    n = ip.ip_network(value, strict=True)
    return str(n), [n]


IPV6_HOMOGLYPHS = str.maketrans("АаВСсЕе", "AaBCcEe")


def normalize(raw):
    value = raw.strip().strip('\ufeff').strip()
    value = value.translate(str.maketrans('–—−', '---'))
    value = re.sub(r'\s*([/-])\s*', r'\1', value)
    if ':' not in value:
        value = value.replace(',', '.')
        value = re.sub(r'\s*\.\s*', '.', value)
    else:
        value = value.translate(IPV6_HOMOGLYPHS)
    return value


OCR = str.maketrans({**dict.fromkeys('OoОо', '0'), **dict.fromkeys('IiLlІі|', '1'),
                    **dict.fromkeys('Зз', '3'), **dict.fromkeys('Ss', '5'),
                    **dict.fromkeys('ВвB', '8'), **dict.fromkeys('Zz', '2')})


def inspect(raw):
    """Return canonical value, proposed correction, error. IPv6: normalize only unambiguous Cyrillic homoglyphs."""
    v = normalize(raw)
    try:
        return parse(v)[0], '', ''
    except ValueError as exc:
        reason = str(exc)
    if ':' in v:
        return None, '', 'Некорректный IPv6: ' + reason
    candidate = v.translate(OCR).strip(';.,()[]{}\"\'')
    try:
        suggestion = parse(candidate)[0]
    except ValueError:
        suggestion = ''
        try:
            if '/' in candidate:
                suggestion = str(ip.IPv4Network(candidate, strict=False))
            elif '-' in candidate:
                a, b = map(ip.IPv4Address, candidate.split('-', 1))
                if a > b:
                    suggestion = f'{b}-{a}'
        except ValueError:
            pass
    return None, suggestion, 'Требуется проверка IPv4: ' + reason
