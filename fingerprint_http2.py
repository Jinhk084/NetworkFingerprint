import hashlib


class HTTP2:

    SETTINGS_INDEX = {
        'header_table_size': 1,
        'enable_push': 2,
        'max_concurrent_streams': 3,
        'initial_window_size': 4,
        'max_frame_size': 5,
        'max_header_list_size': 6
    }

    @staticmethod
    def get_headers(frame: dict) -> str:
        headers = frame.get('headers', [])
        pseudo_headers = headers[:4]
        return ','.join(header[1:2] for header in pseudo_headers)

    @staticmethod
    def get_settings(frame: dict) -> str:
        settings = frame.get('settings', [])
        settings_arr = []

        for item in settings:
            k, v = map(str.strip, item.split('=', 1))
            index = HTTP2.SETTINGS_INDEX.get(k.lower())
            if index:
                settings_arr.append(f'{index}:{v}')

        return ';'.join(settings_arr)

    @staticmethod
    def generate_http2(info: dict) -> (str, str):
        sent_frames = info.get('http2', {}).get('sent_frames', [])

        settings = window_update = priority = pseudo_headers = ''

        for frame in sent_frames:
            frame_type = frame.get('frame_type', '').lower()

            if frame_type == 'settings':
                settings = HTTP2.get_settings(frame)

            elif frame_type == 'headers':
                pseudo_headers = HTTP2.get_headers(frame)
                priority = str(frame['priority']['depends_on'])

            elif frame_type == 'window_update':
                window_update = str(frame['increment'])

        h2_fpt_text = '|'.join([
            settings,
            window_update,
            priority,
            pseudo_headers
        ])

        h2_fpt_md5_hash = hashlib.md5(h2_fpt_text.encode()).hexdigest()

        return h2_fpt_text, h2_fpt_md5_hash
