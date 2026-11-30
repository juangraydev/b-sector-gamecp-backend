from collections import defaultdict
import re
from typing import TypedDict

import database
from config import Settings


class Item(TypedDict):
    slot: int | str
    item_id: int
    table_code: int
    quantity: str | None
    upgrade_data: int | None
    item_name: str | None
    item_code: str | None
    item_type: str | None
    required_level: int | None
    icon_position: int | None
    icon_path: str | None
    attributes: dict[str, str | None]


# The RF table code determines the item table and sprite sheet, not the client.
ITEM_TABLES = {
    0: ("upper", "Upper", "armor", 15),
    1: ("lower", "Lower", "armor", 16),
    2: ("gauntlet", "Gauntlet", "armor", 17),
    3: ("shoe", "Shoes", "armor", 18),
    4: ("helmet", "Helmet", "armor", 14),
    5: ("shield", "Shield", "weapon", 19),
    6: ("weapon", "Weapon", "weapon", 1),
    7: ("cloak", "Cloak", "eleboost", 20),
    8: ("ring", "Ring", "eleboost", 20),
    9: ("amulet", "Amulet", "eleboost", 20),
    10: ("bullet", "Bullet", "ammo", 5),
    11: ("maketool", "Maker tool", "default", 10),
    12: ("bag", "Bag", "default", 7),
    13: ("potion", "Potion", "potion", 6),
    14: ("bag", "Bag", "default", 7),
    15: ("force", "Force", "force", 4),
    16: ("battery", "Battery", "default", 11),
    17: ("ore", "Ore", "ore", 8),
    18: ("resource", "Resource", "resource", 9),
    19: ("force", "Force", "force", 4),
    20: ("booty", "Booty", "booty", 13),
    21: ("map", "Map", "map", 21),
    22: ("town", "Town", "map", 22),
    23: ("battledungeon", "Battle dungeon", "default", 23),
    24: ("animus", "Animus", "default", 24),
    25: ("guardtower", "Guard tower", "default", 26),
    26: ("trap", "Trap", "default", 30),
    27: ("siegekit", "Siege kit", "default", 31),
    28: ("ticket", "Ticket", "default", 32),
    29: ("animus", "Animus", "default", 24),
    30: ("recovery", "Recovery potion", "potion", 6),
    31: ("box", "Box", "potion", 6),
    32: ("firecracker", "Firecracker", "potion", 6),
    33: ("unmannedminer", "Unmanned miner", "default", 34),
    34: ("radar", "Radar", "booty", 35),
    35: ("npclink", "NPC link", "default", 36),
    36: ("coupon", "Coupon", "default", 37),
}

GEAR_SLOTS = ("upper", "lower", "gauntlet", "shoe", "helmet", "shield", "weapon", "cloak")
STORAGE_SLOTS = 100
ITEM_ATTRIBUTES = {
    "Civil": "Race code", "ExpertID1": "Required skill 1", "ExpertLim1": "Required skill 1 level",
    "ExpertID2": "Required skill 2", "ExpertLim2": "Required skill 2 level", "DurUnit": "Durability",
    "GAMinAF": "Minimum attack", "GAMaxAF": "Maximum attack", "MAMinAF": "Minimum defense",
    "MAMaxAF": "Maximum defense", "DefFc": "Defense power", "DefGap": "Defense range",
    "DefFacing": "Defense success rate", "Fire": "Fire", "Water": "Water", "Soil": "Soil", "Wind": "Wind",
    "Eff1Code": "Effect 1 code", "Eff1Unit": "Effect 1 value", "Eff2Code": "Effect 2 code",
    "Eff2Unit": "Effect 2 value", "Eff3Code": "Effect 3 code", "Eff3Unit": "Effect 3 value",
    "Eff4Code": "Effect 4 code", "Eff4Unit": "Effect 4 value", "EffState": "Effect state",
    "Property": "Property", "ActiveCodeKey": "Active effect code", "ActiveEffLv": "Active effect level",
    "Type": "Item type code", "SubType": "Item subtype code", "IsExchange": "Exchange flag",
    "IsSell": "Sell flag", "IsGround": "Drop flag", "IsStore": "Store flag", "IsTime": "Timed flag",
}

def item_attribute_columns() -> str:
    return ", ".join(f"CONVERT(varchar(80), [{column}]) AS [attr_{column}]" for column in ITEM_ATTRIBUTES)


def decode_packed_item(value: int) -> tuple[int, int]:
    unsigned = value & 0xFFFFFFFF
    return unsigned >> 16, (unsigned & 0xFFFF) >> 8


def make_item(slot: int | str, item_id: int, table_code: int, quantity: str | None, upgrade: int | None) -> Item:
    return {
        "slot": slot, "item_id": item_id, "table_code": table_code, "quantity": quantity,
        "upgrade_data": upgrade, "item_name": None, "item_code": None, "item_type": None,
        "required_level": None, "icon_position": None, "icon_path": None, "attributes": {},
    }


def storage_items(row) -> list[Item]:
    items = []
    for slot in range(STORAGE_SLOTS):
        key = row[f"K{slot}"]
        if key is None or key in (-1, 255, 65535):
            continue
        item_id, table_code = decode_packed_item(key)
        amount = row[f"D{slot}"]
        items.append(make_item(slot, item_id, table_code, str(amount if amount and amount > 0 else 1), row[f"U{slot}"]))
    return items


def resolve_items(cursor, settings: Settings, items: list[Item]) -> None:
    grouped: dict[int, set[int]] = defaultdict(set)
    for item in items:
        if item["table_code"] in ITEM_TABLES:
            grouped[item["table_code"]].add(item["item_id"])
    details = {}
    for table_code, ids in grouped.items():
        table, label, folder, sheet = ITEM_TABLES[table_code]
        placeholders = ", ".join(["%s"] * len(ids))
        attributes = item_attribute_columns()
        cursor.execute(
            f"""SELECT [item_id], [item_code], [item_name], [LevelLim] AS required_level,
                       TRY_CONVERT(int, [item_icon]) AS icon_position, {attributes}
                FROM [{settings.db_items_database}].[dbo].[tbl_code_{table}]
                WHERE [item_id] IN ({placeholders})""",
            tuple(sorted(ids)),
        )
        for row in cursor.fetchall():
            key = (table_code, row["item_id"])
            if key in details:
                raise RuntimeError("Duplicate item identifiers in item database")
            details[key] = (row, label, f"/images/items/{folder}/item-1-{sheet}.png")
    for item in items:
        detail = details.get((item["table_code"], item["item_id"]))
        if detail:
            row, label, icon_path = detail
            item.update(
                item_name=row["item_name"], item_code=row["item_code"], item_type=label,
                required_level=row["required_level"], icon_position=row["icon_position"], icon_path=icon_path,
                attributes={label: row[f"attr_{column}"] for column, label in ITEM_ATTRIBUTES.items()},
            )


def history_item_metadata(settings: Settings, content: str) -> dict[str, dict]:
    codes = {
        match.group(1).lower()
        for match in re.finditer(
            r"(?m)^[ \t]*([a-zA-Z0-9]{3,32})(?:_[0-9]+)?(?:_@[0-9a-fA-F]+)?\[[0-9]+\][ \t]*\r?$",
            content,
        )
    }
    codes.update(match.group(1).lower() for match in re.finditer(r"(?m)^[ \t]*- T ([a-zA-Z0-9]{3,32})[ \t]*\r?$", content))
    if len(codes) > 1000:
        raise ValueError("The history file contains too many distinct item codes.")
    if not codes:
        return {}
    tables = {table: (label, folder, sheet) for table, label, folder, sheet in ITEM_TABLES.values()}
    ordered = sorted(codes)
    matches: dict[str, list[dict]] = defaultdict(list)
    with database.connection(settings) as conn:
        cursor = conn.cursor(as_dict=True)
        for offset in range(0, len(ordered), 40):
            batch = ordered[offset:offset + 40]
            placeholders = ", ".join(["%s"] * len(batch))
            attributes = item_attribute_columns()
            queries = [
                f"SELECT '{table}' AS source_table, [item_id], RTRIM([item_code]) AS item_code, [item_name], "
                f"[LevelLim] AS required_level, TRY_CONVERT(int, [item_icon]) AS icon_position, {attributes} "
                f"FROM [{settings.db_items_database}].[dbo].[tbl_code_{table}] "
                f"WHERE [item_code] IN ({placeholders})"
                for table in tables
            ]
            cursor.execute(" UNION ALL ".join(queries), tuple(batch * len(tables)))
            for row in cursor.fetchall():
                code = row["item_code"].strip().lower()
                if code not in codes:
                    continue
                label, folder, sheet = tables[row["source_table"]]
                position = row["icon_position"]
                matches[code].append({
                    "item_name": row["item_name"], "item_type": label,
                    "item_id": row["item_id"], "required_level": row["required_level"],
                    "attributes": {label: row[f"attr_{column}"] for column, label in ITEM_ATTRIBUTES.items()},
                    "icon_position": position if isinstance(position, int) and position >= 0 else None,
                    "icon_path": f"/images/items/{folder}/item-1-{sheet}.png",
                })
    return {code: rows[0] for code, rows in matches.items() if len(rows) == 1}


SUMMARY_FIELDS = ("serial", "name", "level", "race", "class_code", "guild_name", "total_play_minutes")


class DuplicateCharacterName(Exception):
    pass


def character_rows(cursor, world_db: str, condition: str, params: tuple):
    gear = ", ".join(f"b.[EK{i}] AS gear_key_{i}, b.[EU{i}] AS gear_upgrade_{i}" for i in range(8))
    accessories = ", ".join(f"g.[EK{i}] AS accessory_key_{i}" for i in range(6))
    cursor.execute(
        f"""SELECT b.[Serial] AS serial, b.[AccountSerial] AS account_serial,
                   b.[Name] AS name, b.[Lv] AS level, b.[Race] AS race,
                   RTRIM(b.[Class]) AS class_code, b.[Gold] AS gold, b.[Dalant] AS dalant,
                   g.[TotalPlayMin] AS total_play_minutes, g.[HP] AS hp, g.[FP] AS fp, g.[SP] AS sp,
                   g.[PvpPoint] AS certain_points, g.[PvpCashBag] AS temporary_points,
                   g.[PvP_0] AS kills, g.[Die_0] AS deaths, gu.[id] AS guild_name,
                   {gear}, {accessories}
            FROM [{world_db}].[dbo].[tbl_base] b
            LEFT JOIN [{world_db}].[dbo].[tbl_general] g ON g.[Serial] = b.[Serial]
            LEFT JOIN [{world_db}].[dbo].[tbl_guild] gu ON gu.[Serial] = g.[GuildSerial]
            WHERE b.[DCK] = 0 AND {condition}
            ORDER BY b.[Lv] DESC, b.[Name] ASC, b.[Serial] ASC""",
        params,
    )
    return cursor.fetchall()


def character_profile(cursor, settings: Settings, row, account_serial: int):
    world_db = settings.db_world_database
    serial = row["serial"]
    equipment = []
    for index, slot in enumerate(GEAR_SLOTS):
        item_id = row[f"gear_key_{index}"]
        if item_id is not None and item_id != -1:
            equipment.append(make_item(slot, item_id, index, None, row[f"gear_upgrade_{index}"]))
    for index in range(6):
        key = row[f"accessory_key_{index}"]
        if key is not None and key not in (0, -1, 255, 65535):
            item_id, table_code = decode_packed_item(key)
            equipment.append(make_item(f"accessory{index}", item_id, table_code, None, None))
    columns = ", ".join(f"s.[{prefix}{i}]" for i in range(STORAGE_SLOTS) for prefix in ("K", "D", "U"))
    cursor.execute(
        f"""SELECT {columns} FROM [{world_db}].[dbo].[tbl_inven] s
            INNER JOIN [{world_db}].[dbo].[tbl_base] b ON b.[Serial] = s.[Serial]
            WHERE b.[Serial] = %s AND b.[AccountSerial] = %s AND b.[DCK] = 0""",
        (serial, account_serial),
    )
    inventory_row = cursor.fetchone()
    inventory = storage_items(inventory_row) if inventory_row is not None else None
    cursor.execute(
        f"""SELECT {columns} FROM [{world_db}].[dbo].[tbl_AccountTrunk] s
            WHERE s.[AccountSerial] = %s""",
        (account_serial,),
    )
    bank_row = cursor.fetchone()
    bank = storage_items(bank_row) if bank_row is not None else None
    resolve_items(cursor, settings, equipment + (inventory if inventory is not None else []) + (bank if bank is not None else []))
    return {
        "character": {field: row[field] for field in SUMMARY_FIELDS},
        "stats": {field: row[field] for field in ("gold", "dalant", "hp", "fp", "sp", "certain_points", "temporary_points", "kills", "deaths")},
        "equipment": equipment,
        "inventory": inventory,
        "bank": bank,
        "storage_slots": STORAGE_SLOTS,
    }


def my_characters(settings: Settings, username: str, serial: int | None):
    user_db, world_db = settings.db_user_database, settings.db_world_database
    with database.connection(settings) as conn:
        cursor = conn.cursor(as_dict=True)
        cursor.execute(
            f"""SELECT ua.[serial] AS account_serial
                FROM [{user_db}].[dbo].[tbl_UserAccount] ua
                INNER JOIN [{user_db}].[dbo].[tbl_rfaccount] rf ON rf.[id] = ua.[id]
                WHERE ua.[id] = CONVERT(binary(13), CONVERT(varchar(13), %s))""",
            (username,),
        )
        account = cursor.fetchone()
        if account is None:
            return None
        account_serial = account["account_serial"]
        condition = "AND b.[Serial] = %s" if serial is not None else ""
        rows = character_rows(
            cursor, world_db, f"b.[AccountSerial] = %s {condition}",
            (account_serial, serial) if serial is not None else (account_serial,),
        )
        if serial is None:
            return {"characters": [{field: row[field] for field in SUMMARY_FIELDS} for row in rows]}
        if not rows:
            return None
        return character_profile(cursor, settings, rows[0], account_serial)


def search_character(settings: Settings, name: str):
    with database.connection(settings) as conn:
        cursor = conn.cursor(as_dict=True)
        rows = character_rows(cursor, settings.db_world_database, "b.[Name] = %s", (name,))
        if not rows:
            return None
        if len(rows) != 1:
            raise DuplicateCharacterName
        return character_profile(cursor, settings, rows[0], rows[0]["account_serial"])
