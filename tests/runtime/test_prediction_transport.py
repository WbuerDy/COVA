import io
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from contract_evidence.runtime.prediction import _request


class PredictionTransportTests(unittest.TestCase):
    def test_http_rejection_preserves_server_reason_without_retry(self):
        error = HTTPError('http://localhost/chat/completions',400,'Bad Request',{},
                          io.BytesIO(b'{"error":{"message":"Unsupported schema feature uniqueItems"}}'))
        with patch('contract_evidence.runtime.prediction.urllib.request.urlopen',side_effect=error) as remote:
            with self.assertRaisesRegex(OSError,'400.*Unsupported schema feature uniqueItems'):
                _request('http://localhost',dict(model='test'),10)
        self.assertEqual(remote.call_count,1)


if __name__=='__main__':
    unittest.main()
