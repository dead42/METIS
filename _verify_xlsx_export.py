import asyncio
import main
from models import ExportOptions


class FakeSession:
    analyst_id = 1
    analyst_name = "verify-script"
    email = "verify@local"
    is_admin = True


main.get_current_user = lambda token: FakeSession()

options = ExportOptions(investigation_ids=[1, 2, 3, 4])
result = asyncio.run(main.export_xlsx(options, session_token="x"))
print("type:", type(result))
print("media_type:", result.media_type)

# Drain the StreamingResponse body iterator to force the workbook to actually
# save() and confirm no exception occurs while writing every sheet.


async def drain():
    total = 0
    async for chunk in result.body_iterator:
        total += len(chunk)
    return total


size = asyncio.run(drain())
print("XLSX bytes:", size)
