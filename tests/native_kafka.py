"""Offline error classification with requirements-services.txt. Run python -m unittest tests.native_kafka."""
from types import SimpleNamespace
import unittest

from confluent_kafka import KafkaError, KafkaException

from scripts.broker_recovery import read_bounds
from scripts.quorum import WatermarkHandleLost, WatermarkLeaderChanged


class NativeRangeErrors(unittest.TestCase):
    def test_only_leader_transfer_bounds_or_destroyed_handles_can_reopen(self):
        for size in (0,12,24):
            for code in (KafkaError.NOT_LEADER_FOR_PARTITION,KafkaError._DESTROY_BROKER,
                         KafkaError.TOPIC_AUTHORIZATION_FAILED,KafkaError.UNKNOWN_TOPIC_OR_PART,
                         KafkaError._TIMED_OUT):
                with self.subTest(size=size,code=code):
                    expected, outcome = KafkaException,'pending'
                    if code==KafkaError._DESTROY_BROKER:
                        expected, outcome = WatermarkHandleLost,'watermark_lost'
                    elif size==12 and code==KafkaError.NOT_LEADER_FOR_PARTITION:
                        expected, outcome = WatermarkLeaderChanged,'leader_changed'
                    record = dict(outcome='pending',ranges=1)
                    calls = []
                    def fail(part,*,timeout,cached):
                        calls.append((part,timeout,cached))
                        raise KafkaException(KafkaError(code))
                    source = SimpleNamespace(get_watermark_offsets=fail)
                    with self.assertRaises(expected):
                        read_bounds(source,'partition',3,size,record)
                    self.assertEqual(calls,[('partition',3,False)])
                    self.assertEqual(record,dict(outcome=outcome,ranges=1))
