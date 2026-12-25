from datetime import timedelta
from temporalio import workflow
from temporalio.common import RetryPolicy

@workflow.defn
class Deliver:
    @workflow.run
    async def run(self, ref: str) -> int:
        return await workflow.execute_activity('save_receipt', ref,
            start_to_close_timeout=timedelta(seconds=15),
            retry_policy=RetryPolicy(maximum_attempts=3, initial_interval=timedelta(seconds=1)))
