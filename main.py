from fingerprint_ja3 import JA3
from fingerprint_ja4 import JA4
from fingerprint_http2 import HTTP2

# 访问 https://tls.peet.ws/api/all 获得
api_all = {
    "donate": "Please consider donating to keep this API running. Visit https://tls.peet.ws",
    "ip": "58.152.116.165:3406",
    "http_version": "h2",
    "method": "GET",
    "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "tls": {
        "ciphers": [
            "TLS_GREASE (0x6A6A)",
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            "TLS_RSA_WITH_AES_256_CBC_SHA"
        ],
        "extensions": [
            {
                "name": "TLS_GREASE (0x5a5a)"
            },
            {
                "name": "extended_master_secret (23)",
                "master_secret_data": "",
                "extended_master_secret_data": ""
            },
            {
                "name": "signed_certificate_timestamp (18)"
            },
            {
                "name": "signature_algorithms (13)",
                "signature_algorithms": [
                    "ecdsa_secp256r1_sha256",
                    "rsa_pss_rsae_sha256",
                    "rsa_pkcs1_sha256",
                    "ecdsa_secp384r1_sha384",
                    "rsa_pss_rsae_sha384",
                    "rsa_pkcs1_sha384",
                    "rsa_pss_rsae_sha512",
                    "rsa_pkcs1_sha512"
                ]
            },
            {
                "name": "supported_versions (43)",
                "versions": [
                    "TLS_GREASE (0xcaca)",
                    "TLS 1.3",
                    "TLS 1.2"
                ]
            },
            {
                "name": "server_name (0)",
                "server_name": "tls.peet.ws"
            },
            {
                "name": "psk_key_exchange_modes (45)",
                "PSK_Key_Exchange_Mode": "PSK with (EC)DHE key establishment (psk_dhe_ke) (1)"
            },
            {
                "name": "status_request (5)",
                "status_request": {
                    "certificate_status_type": "OSCP (1)",
                    "responder_id_list_length": 0,
                    "request_extensions_length": 0
                }
            },
            {
                "name": "extensionRenegotiationInfo (boringssl) (65281)",
                "data": "00"
            },
            {
                "name": "ec_point_formats (11)",
                "elliptic_curves_point_formats": [
                    "0x00"
                ]
            },
            {
                "name": "extensionEncryptedClientHello (boringssl) (65037)",
                "data": "0000010001e10020e5849f19e648c636ae84945de5a24feb9fda85085c7632b32e6748e2bcd9141400b0a43074666e0345a5fe079bc06f0632ed21dc52986f0c635aa1dc4755ddc11c4ab2d86178213ee2f09f8f6b66c2de3a5a4f7760d04950d1dd67f5efffebd7f367a858baffcc909108b44323407b26c142733e4e3c5d33f071695d9f02030a939cf06398afa0208e01b711b5011a7967bd746d6e7acb729603416df72ca4b68452ddc80e483d77a97cbde864b7e7f2f382dffe8fa3d35f0f915de5640145cc3286d40c06d4da5f7bfd70049d336d8870ef"
            },
            {
                "name": "application_layer_protocol_negotiation (16)",
                "protocols": [
                    "h2",
                    "http/1.1"
                ]
            },
            {
                "name": "supported_groups (10)",
                "supported_groups": [
                    "TLS_GREASE (0xeaea)",
                    "X25519MLKEM768 (4588)",
                    "X25519 (29)",
                    "P-256 (23)",
                    "P-384 (24)"
                ]
            },
            {
                "name": "key_share (51)",
                "shared_keys": [
                    {
                        "TLS_GREASE (0xeaea)": "00"
                    },
                    {
                        "X25519MLKEM768 (4588)": "58a7a3dfb2b4cddcbca840048ca37b70294c45bc9e886a575a36bfa4f72f1b110279bc5717f9c9d2887599e613fc04a550cb09e3d35dcf7c691ed025a0325e7f3ca6daba97cfe1390c1534fa5b763302077820ce2d233e64a86d01c65ef1858d3b317ecffbba7021ac3517541d4c9fc0813ff62066143c1b6acc866d048597d8074bc35c1d2b48bc185f8f7319cfbb9817019d15319082787b48207d89b4cdf9660b32fcba0bb173cf81a4d23146c8a564d40179fbb359069703bc7bb0b7f4283c17a0be23bd8fb0c1ee359f4f5aa20e01ca23181a81c8bba7f94f60669912f46623878e9f8b08ce8374e3a1ce36863aa91712e463061fe890415b36e6a18755d160087006f2257f2ce33a3dc36cb2d305c3c99bee9a8d2abca531e478e538023af2651b359beca39595c665da16c6fa3395fe2b0fd7b0c26dc54925349a1a7910240343c5808ea1b70d52b42865666a57d64f47c5c7db3611803aac0d75815ae77965522d644c4e94412f6c281c1d895847a072dcbc8eea004bee7cca68dcba84a3a112537b4a1766c8a3ac305339fa533d7dc380b80681a206a0ceaa759d5895b7949099ea1cc3d72660a605ddbb9d1814b5663960bba8342a2378b577985db6a181a210c9603d892ca07fa9194ad6aef29332dc96a264541f605c0298633d32e5c55b346a5a71ad0879be404884b79a7f3340ab29e74b62169a9267cf1c151405f32f8c6a62094984c3e802e85b5df649126e1b1050674550f094876c2b3014a042468bef336e68b55bf6466138a4bd99016a44a0469695516bda631be1169ef5a6951c1ee7e615fc5a997f547f7a0b517ae4b5219caa7ec253d992c04cbab733322922b923f736840096bdccc115869a284974717531c725056cc989be2b63002cf9c0b2827465fc942ac444b10ba12d798178accc80e28a0a0a0c8ca17eb7753d88865f121c8d841917a3710872a471e69a2dd7354ab50975243694e7c7504e186561f80f80abcc57d3180509a8cc02b8a90317d33949f7e3b2a017c137da0452b580c36138e7d945018b84278c039753bff6c3cda0ab9582ac09c111312c4aa3e1c53f15d4813b16a5f626896e23a07e5b5f70f8a9c1d67d4b906e7eb6bbd6d41495ab9f572c27a9d808f46ab568536b9a706b57f5260da9ca8f3677aaeaca4171a93e18ab8e598104879ff63c4898909887b9a59e7bcd68361cdc19623c324cc652623eea3341bcccd2f69886b6b89a66b0dd39304614a82e2b8c3abb6ec3517fe11c37efa4091ea224dfc41874117f1df7852d00cb5739ca193572cd01346c0570da6c9bd9965a509c0c0f130f5b271f5fe59499c04dfff5065e8c0963942f845576b4e73c5a256f1a43a5ffe200fea885bdf825b4abcc93c537b902b002117dc9a71a141508b9ec3eb2e16b70c936d08a718cf666fe97c30bf607256b5ba876001b922c85066b86d64e5eb5cb12325ad10021ac880a161bcf2e857ffbb52d8a9863eedb3053520bdd7853b18718b68b7d76f49e21d3bc6b673395b27f5264c83e004315584e922ab348505e7d91906e6916284565fa1a74ff8bc5cb1c140a618c901cc5ee08af7783c085469447a522cef04e60b73d4de954b00b918b185ae01286e42b8569cc07dad0ffab61a02f96deb3179b79ef44e275799db9b376b70e6efb740aaf32a3715d5c019e76bbe1ef7d7422d2a4581d7e2f627e69"
                    },
                    {
                        "X25519 (29)": "7b360129ae0241f142f6f2cd6a2671c6d565b864db3d555d10f73a5251788b37"
                    }
                ]
            },
            {
                "name": "session_ticket (35)",
                "data": ""
            },
            {
                "name": "application_settings (17613)",
                "protocols": [
                    "h2"
                ]
            },
            {
                "name": "compress_certificate (27)",
                "algorithms": [
                    "brotli (2)"
                ]
            },
            {
                "name": "TLS_GREASE (0x6a6a)"
            }
        ],
        "tls_version_record": "771",
        "tls_version_negotiated": "772",
        "ja3": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,23-18-13-43-0-45-5-65281-11-65037-16-10-51-35-17613-27,4588-29-23-24,0",
        "ja3_hash": "8fb427b1ddf0960084b59c1d2d0d8202",
        "ja4": "t13d1516h2_8daaf6152771_8802cfb92a1f",
        "ja4_r": "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0000,0005,000a,000b,000d,0012,0017,001b,0023,002b,002d,0033,44cd,fe0d,ff01_0403,0804,0401,0503,0805,0501,0806,0601",
        "peetprint": "GREASE-772-771|2-1.1|GREASE-4588-29-23-24|1027-2052-1025-1283-2053-1281-2054-1537|1|2|GREASE-4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53|0-10-11-13-16-17613-18-23-27-35-43-45-5-51-65037-65281-GREASE-GREASE",
        "peetprint_hash": "1d4ffe9b0e34acac0bd883fa7f79d7b5",
        "client_random": "2bb47d037320859fa627590891b06ae777bae0b2de8e85fdbc082dcb0f560c29",
        "session_id": "88b8850987dde6884b5a46c407a5083255f72dc5d60dab3a977aea4c4f07d255"
    },
    "http2": {
        "akamai_fingerprint": "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
        "akamai_fingerprint_hash": "52d84b11737d980aef856699f885ca86",
        "sent_frames": [
            {
                "frame_type": "SETTINGS",
                "length": 24,
                "settings": [
                    "HEADER_TABLE_SIZE = 65536",
                    "ENABLE_PUSH = 0",
                    "INITIAL_WINDOW_SIZE = 6291456",
                    "MAX_HEADER_LIST_SIZE = 262144"
                ]
            },
            {
                "frame_type": "WINDOW_UPDATE",
                "length": 4,
                "increment": 15663105
            },
            {
                "frame_type": "HEADERS",
                "stream_id": 1,
                "length": 463,
                "headers": [
                    ":method: GET",
                    ":authority: tls.peet.ws",
                    ":scheme: https",
                    ":path: /api/all",
                    "sec-ch-ua: \\\"Chromium\\\";v=\\\"140\\\", \\\"Not=A?Brand\\\";v=\\\"24\\\", \\\"Google Chrome\\\";v=\\\"140\\",
                    "sec-ch-ua-mobile: ?0",
                    "sec-ch-ua-platform: \\\"macOS\\",
                    "upgrade-insecure-requests: 1",
                    "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
                    "accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
                    "sec-fetch-site: none",
                    "sec-fetch-mode: navigate",
                    "sec-fetch-user: ?1",
                    "sec-fetch-dest: document",
                    "accept-encoding: gzip, deflate, br, zstd",
                    "accept-language: zh-CN,zh;q=0.9",
                    "priority: u=0, i"
                ],
                "flags": [
                    "EndStream (0x1)",
                    "EndHeaders (0x4)",
                    "Priority (0x20)"
                ],
                "priority": {
                    "weight": 256,
                    "depends_on": 0,
                    "exclusive": 1
                }
            }
        ]
    },
    "tcpip": {
        "ip": {},
        "tcp": {}
    }
}

# JA3 指纹计算
ja3_text, ja3_hash = JA3.generate_ja3(api_all['tls'])
print(f"{ja3_text == api_all['tls']['ja3']} ja3_text: {ja3_text}")
print(f"{ja3_hash == api_all['tls']['ja3_hash']} ja3_hash: {ja3_hash}")

# JA4 指纹计算
# 从 https://tls.peet.ws/api/all 获取JA4指纹和官方的计算方式不一致
# peet.ws 在 JA4_c 计算的时候没有删除 server_name 扩展值
ja4 = JA4.generate_ja4(api_all)
print(f"{ja4 == api_all['tls']['ja4']} ja4: {ja4}")

# HTTP2 指纹计算
http2_text, http2_hash = HTTP2.generate_http2(api_all)
print(f"{http2_text == api_all['http2']['akamai_fingerprint']} http2_text: {http2_text}")
print(f"{http2_hash == api_all['http2']['akamai_fingerprint_hash']} http2_hash: {http2_hash}")
