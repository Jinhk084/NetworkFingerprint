import csv


def parse_cipher_csv(file_path):
    cipher_map = {}

    with open(file_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            name = row["Description"].strip()
            if name.startswith("TLS_"):
                hex_parts = row["Value"].strip().split(',')
                hex_str = ''.join(p.replace("0x", "") for p in hex_parts)
                cipher_map[name] = int(hex_str, 16)

    # 根据 cipher_map 的 value 升序排序
    sorted_cipher_map = dict(
        sorted(cipher_map.items(), key=lambda item: item[1])
    )

    return sorted_cipher_map


def parse_extension_csv(file_path):
    extension_map = {}
    with open(file_path, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            raw_name = row.get('Extension Name', '').strip()
            raw_value = row.get('Value', '').strip()

            # 跳过无效项
            if not raw_name or not raw_value: continue
            # 排除未分配
            if raw_name.lower() == 'unassigned':  continue
            # 忽略保留
            if 'Reserved' in raw_name or 'Private' in raw_name: continue

            if len(raw_name.split(' ')) > 1:
                raw_name = raw_name.split(' ')[0]

            extension_map[raw_name] = int(raw_value)
    return extension_map


def parse_signature_schemes_csv(file_path):
    signature_map = {}
    with open(file_path, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            raw_name = row.get('Description', '').strip()
            raw_value = row.get('Value', '').strip()

            if not raw_name or not raw_value: continue
            if raw_name.lower() == 'unassigned':  continue
            if 'Reserved' in raw_name or 'Private' in raw_name: continue

            signature_map[raw_name] = int(raw_value, 16)

    return signature_map


# 来自: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
print(parse_cipher_csv('tls-cipher-suites.csv'))

# 来自: https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml
print(parse_extension_csv('tls-extension.csv'))

# 来自: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#signature-schemes
print(parse_signature_schemes_csv('tls-signaturescheme.csv'))
