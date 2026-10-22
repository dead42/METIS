"""Export the current database's full security-rule catalog for fresh installs."""

import argparse

from database import DatabaseHandler
from security_rule_seed import PACKAGED_RULES_PATH, export_rule_catalog


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default=PACKAGED_RULES_PATH, help='Destination .jsonl.gz file')
    args = parser.parse_args()

    database = DatabaseHandler()
    try:
        count = export_rule_catalog(database, args.output)
        print(f'Exported {count} detection rules to {args.output}')
    finally:
        database.close()


if __name__ == '__main__':
    main()