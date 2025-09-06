import re
import hashlib

from tls_constants import CIPHER_SUITE_MAP


class JA3:

    @staticmethod
    def get_cipher_text(ciphers: list) -> str:
        return '-'.join(
            str(CIPHER_SUITE_MAP[c]) for c in ciphers if 'TLS_GREASE' not in c
        )

    @staticmethod
    def get_extension_text(extensions: list) -> str:
        return '-'.join(
            re.search(r'\((\d+)\)', ext['name']).group(1)
            for ext in extensions if 'TLS_GREASE' not in ext['name']
        )

    @staticmethod
    def get_curve_text(extensions: list) -> str:
        for ext in extensions:
            if 'supported_groups' in ext['name']:
                return '-'.join(
                    re.search(r'\((\d+)\)', g).group(1)
                    for g in ext['supported_groups'] if 'TLS_GREASE' not in g
                )
        return ''

    @staticmethod
    def get_ec_point_formats_text(extensions: list) -> str:
        for ext in extensions:
            if 'ec_point_formats' in ext['name']:
                return '-'.join([
                    str(int(pf, 16)) for pf in ext['elliptic_curves_point_formats']
                ])
        return ''

    @staticmethod
    def generate_ja3(tls: dict) -> (str, str):
        ciphers = tls.get('ciphers', [])
        extensions = tls.get('extensions', [])

        version = tls.get('tls_version_record', '')
        cipher_text = JA3.get_cipher_text(ciphers)
        extension_text = JA3.get_extension_text(extensions)
        curve_text = JA3.get_curve_text(extensions)
        ec_text = JA3.get_ec_point_formats_text(extensions)

        ja3_text = ','.join([
            version,
            cipher_text,
            extension_text,
            curve_text,
            ec_text
        ])
        ja3_md5_hash = hashlib.md5(ja3_text.encode()).hexdigest()

        return ja3_text, ja3_md5_hash
