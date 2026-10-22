import asyncio
import main
from models import ExportOptions

class FakeSession:
    analyst_id = 1
    analyst_name = "System Administrator"
    email = "admin@metis.local"
    is_admin = True

main.get_current_user = lambda token: FakeSession()

options = ExportOptions(investigation_ids=[1, 2, 3, 4])

async def drain_to_file(resp, path):
    with open(path, "wb") as f:
        async for chunk in resp.body_iterator:
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8")
            f.write(chunk)

async def main_run():
    resp = await main.export_pdf(options, session_token="x")
    await drain_to_file(resp, "_report.pdf")
    print("pdf written")

asyncio.run(main_run())
