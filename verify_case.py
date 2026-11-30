"""Read-only validation of saved Northstar forensic evidence."""
from __future__ import annotations

import argparse
from pathlib import Path
from forensics import load_case, status_name


def main():
    parser=argparse.ArgumentParser(description="Independent integrity check of a synthetic Northstar case")
    parser.add_argument("case_dir",type=Path,help="cases/<CASE_ID> directory")
    args=parser.parse_args()
    data=load_case(args.case_dir)
    print("Дело:",data["case_id"])
    print("Събития:",len(data["events"]))
    print("Час на първоначалното отваряне:",data["first"]["timestamp_utc"] if data["first"] else "няма")
    print("Засегнати учебни сметки:",len(data["affected"]))
    for a in data["affected"]:
        print(" ",a["account_id"],a["read_event"],a["read_time"])
    print("Извеждане:",status_name(data))
    print("Вътрешна SHA-256 верига:","OK" if data["chain_ok"] else "ПРОБЛЕМ",data["chain_reason"])
    print("Хешове на файловете:","OK" if not data["hash_errors"] else "ПРОБЛЕМ")
    for name in data["hash_errors"]:
        print(" Изменен файл:",name)
    if not data["chain_ok"] or data["hash_errors"]:
        raise SystemExit(1)


if __name__=="__main__":
    main()
