import re
import hashlib

from tls_constants import CIPHER_SUITE_MAP, SIGNATURE_ALGORITHMS_MAP


class JA4:

    @staticmethod
    def get_ja4a(info: dict) -> str:
        tls = info.get('tls', {})
        ciphers = tls.get('ciphers', [])
        extensions = tls.get('extensions', [])

        # 协议
        protocol = 't'
        # 协商的 TLS 版本
        version = '13' if tls.get('tls_version_negotiated') == '772' else '12'
        # SNI 类型
        sni = 'd' if any('server_name' in ext.get('name', '') for ext in extensions) else 'i'
        # 密码套件数量
        number_of_cipher_suites = sum('TLS_GREASE' not in c for c in ciphers)
        # 扩展数量
        number_of_extensions = sum('TLS_GREASE' not in ext.get('name', '') for ext in extensions)
        # ALPN
        alpn = 'h2' if info.get('http_version') == 'h2' else 'h1'

        return f'{protocol}{version}{sni}{number_of_cipher_suites}{number_of_extensions}{alpn}'

    @staticmethod
    def get_ja4b(info: dict) -> str:
        tls = info.get('tls', {})
        ciphers = tls.get('ciphers', [])

        # 非 GREASE cipher ID
        cipher_ids = [
            CIPHER_SUITE_MAP[cipher]
            for cipher in ciphers
            if 'TLS_GREASE' not in cipher
        ]

        # 升序排序并转换为十六进制字符串并拼接
        cipher_str = ','.join(f'{id_int:04x}' for id_int in sorted(cipher_ids))

        # 计算 SHA256 并截取前 12 位
        return hashlib.sha256(cipher_str.encode()).hexdigest()[:12]

    @staticmethod
    def get_ja4c(info: dict) -> str:
        tls = info.get('tls', {})
        extensions = tls.get('extensions', [])

        # 非 GREASE extension
        non_grease_ext = [
            ext for ext in extensions
            if 'TLS_GREASE' not in ext.get('name', '')
        ]

        extension_ids = []
        signature_ids = []

        for ext in non_grease_ext:
            name = ext.get('name', '')

            # 排除 ALPN 扩展
            if name.split(' ')[0] == 'application_layer_protocol_negotiation': continue
            # 排除 SNI 扩展: 删除下面这一行JA4结果和 https://tls.peet.ws/api/all 结果一致
            if name.split(' ')[0] == 'server_name': continue

            match = re.search(r'\((\d+)\)', name)
            if match:
                extension_ids.append(int(match.group(1)))

            # 提取 signature_algorithms 扩展内容 (后半段)
            if 'signature_algorithms' in name and 'signature_algorithms' in ext:
                for signature in ext['signature_algorithms']:
                    signature_ids.append(SIGNATURE_ALGORITHMS_MAP[signature])

        # 构造十六进制字符串
        extension_str = ','.join(f'{eid:04x}' for eid in sorted(extension_ids))
        signature_str = ','.join(f'{sid:04x}' for sid in signature_ids)

        # 拼接 JA4C 原始文本
        ja4c_raw = f'{extension_str}_{signature_str}'

        return hashlib.sha256(ja4c_raw.encode()).hexdigest()[:12]

    @staticmethod
    def generate_ja4(info: dict) -> str:
        ja4a = JA4.get_ja4a(info)
        ja4b = JA4.get_ja4b(info)
        ja4c = JA4.get_ja4c(info)

        return f'{ja4a}_{ja4b}_{ja4c}'
