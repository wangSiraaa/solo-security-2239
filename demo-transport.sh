#!/usr/bin/env bash
# 运输调度演示：同简称两份委托各自出件、历史预约发车、落空换日、凭原票续班。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLI="$ROOT/seal-cabinet"
WORK="${1:-$(mktemp -d /tmp/sealcab-transport-XXXXXX)}"
mkdir -p "$WORK"

green() { printf '\n\033[1;32m[PASS]\033[0m %s\n' "$*"; }
blue()  { printf '\n\033[1;36m[STEP]\033[0m %s\n' "$*"; }
fail()  { printf '\n[FAIL] %s\n' "$*" >&2; exit 1; }
jk()    { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }

echo "运输调度演示工作目录：$WORK"
export SEALCAB_HOME="$WORK/case"
"$CLI" init --json > "$WORK/00-init.json"

# ---------------------------------------------------------------------------
blue "两笔同简称委托各有一份不同的待送原件"
"$CLI" scenario gen8 >/dev/null
OB="$("$CLI" order submit --generation 8 --blocks B --code JY-001 --json | jk order_id)"
"$CLI" copy receive "$OB" B --from-source >/dev/null
"$CLI" seal "$OB" --json >/dev/null
OBC="$("$CLI" order submit --generation 8 --blocks B,C --code JY-001 --json | jk order_id)"
"$CLI" copy receive "$OBC" B --from-source >/dev/null
"$CLI" copy receive "$OBC" C --from-source >/dev/null
"$CLI" seal "$OBC" --json >/dev/null

"$CLI" order lookup JY-001 > "$WORK/01-candidates.txt"
grep -q "$OB" "$WORK/01-candidates.txt"
grep -q "$OBC" "$WORK/01-candidates.txt"
[[ "$(grep -c '命中' "$WORK/01-candidates.txt")" -ge 1 ]]
green "同简称 JY-001 命中两份正式委托；各自来源与范围可区分（$OB=B，$OBC=B,C）"

"$CLI" transport driver-register --driver-id 甲 --name 甲 --slots 柜位1 --json >/dev/null
"$CLI" transport driver-register --driver-id 乙 --name 乙 --slots 柜位1 --json >/dev/null
"$CLI" transport vehicle-register --vehicle-id 车1 --cabins 柜位1 \
  --depart-at '当日16:00' --window '当日08:00-10:00' \
  --next-depart-at '次日07:30' --next-window '次日07:00-09:00' --json >/dev/null

RL_B="$("$CLI" transport record --order "$OB" --driver 甲 --bundle "$WORK/route-b" --json | jk record_id)"
RL_BC="$("$CLI" transport record --order "$OBC" --driver 乙 --bundle "$WORK/route-bc" --json | jk record_id)"
[[ ! -e "$WORK/route-b/documents/C-handover.txt" ]]
[[ -e "$WORK/route-bc/documents/C-handover.txt" ]]
green "甲只领到原页 B（无 C），乙按新单领到 B+C；未公开块不随之出件"

# ---------------------------------------------------------------------------
blue "以仍在有效期的历史具名预约为派车依据，当天赶上签收窗"
RSV_A="$("$CLI" transport reservation-create --order "$OB" --driver 甲 --vehicle 车1 \
  --departure DEP-1 --cabin 柜位1 --reservation-at '当日08:00-10:00' \
  --valid-until '当日16:00' --approved-by 当班柜员 --json | jk reservation_id)"
"$CLI" transport load --reservation "$RSV_A" --json > "$WORK/02-load-a.json"
python3 -c 'import json;d=json.load(open("'"$WORK"'/02-load-a.json"));assert d["on_time"] and d["binding_mode"]=="active_reservation"'
AT_A="$(jk attempt_id < "$WORK/02-load-a.json")"
"$CLI" transport drive --reservation "$RSV_A" --json > "$WORK/03-drive-a.json"
"$CLI" transport drive --reservation "$RSV_A" --json > "$WORK/04-drive-a-again.json"
python3 - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
first = json.load(open(f"{w}/03-drive-a.json"))
again = json.load(open(f"{w}/04-drive-a-again.json"))
assert again.get("idempotent") or again.get("already_driven")
assert again["drive"]["drive_id"] == first["drive_id"]
PY
green "甲凭有效历史预约当天发车；离开再回班只读回同一笔出车"

# ---------------------------------------------------------------------------
blue "只改变同一司机的委派：路联改指后，预约司机不符即拒绝"
"$CLI" transport reassign --record "$RL_B" --driver 乙 --json >/dev/null
RSV_X="$("$CLI" transport reservation-create --order "$OB" --driver 甲 --vehicle 车1 \
  --departure DEP-1 --cabin 柜位1 --json | jk reservation_id)"
set +e
"$CLI" transport load --reservation "$RSV_X" --json > "$WORK/05-mismatch.json"
rc=$?
set -e
[[ "$rc" != "0" ]]
python3 - "$WORK" <<'PY'
import json, sys
d = json.load(open(f"{sys.argv[1]}/05-mismatch.json"))
assert d["error"] == "E_DRIVER_MISMATCH", d
PY
[[ ! -e "$WORK/route-b/replica/C.bin" ]]
green "委派改为乙后，甲的原页仍未多出任何材料，且不会误发"

# ---------------------------------------------------------------------------
blue "装车时重新核准委托：当天新号赶不上发车，验件换日；凭原票续下一班"
RSV_B="$("$CLI" transport reservation-create --order "$OBC" --driver 乙 --vehicle 车1 \
  --departure DEP-1 --cabin 柜位1 --reservation-at '当日08:00-10:00' \
  --valid-until '当日16:00' --approved-by 当班柜员 --json | jk reservation_id)"
"$CLI" transport load --reservation "$RSV_B" --scope-policy revalidate_at_load --json > "$WORK/06-load-b.json"
python3 - "$WORK" <<'PY'
import json, sys
d = json.load(open(f"{sys.argv[1]}/06-load-b.json"))
assert d["on_time"] is False and d["status"] == "signing_missed"
assert d["binding_mode"] == "revalidate_at_load"
PY
AT_B="$(jk attempt_id < "$WORK/06-load-b.json")"
"$CLI" transport drive --reservation "$RSV_B" --json > "$WORK/07-drive-b.json" || true
python3 - "$WORK" <<'PY'
import json, sys
d = json.load(open(f"{sys.argv[1]}/07-drive-b.json"))
assert d["status"] == "not_driven"
PY
"$CLI" transport defer --attempt "$AT_B" --json > "$WORK/08-defer.json"
python3 - "$WORK" <<'PY'
import json, sys
d = json.load(open(f"{sys.argv[1]}/08-defer.json"))
assert d["status"] == "carried_forward"
assert d["departure_id"] == "DEP-2"
assert d["no_reopen_required"] is True
PY
"$CLI" transport drive --reservation "$RSV_B" --json > "$WORK/09-drive-b2.json"
python3 - "$WORK" <<'PY'
import json, sys
d = json.load(open(f"{sys.argv[1]}/09-drive-b2.json"))
assert d["status"] == "driven"
PY
green "乙的原件当天落空，凭原预约与原封条续到下一班；未重开委托"

# ---------------------------------------------------------------------------
blue "司机侧独立复核只认披露块，且全程不会出现第二次派车"
"$CLI" transport verify --record "$RL_B" --json > "$WORK/10-verify-b.json"
"$CLI" transport verify --record "$RL_BC" --json > "$WORK/11-verify-bc.json"
python3 - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
b = json.load(open(f"{w}/10-verify-b.json"))
bc = json.load(open(f"{w}/11-verify-bc.json"))
assert b["status"] == "partial" and b["verified_blocks"] == ["B"]
assert bc["status"] == "partial" and bc["verified_blocks"] == ["B", "C"]
PY
"$CLI" transport status --json > "$WORK/12-status.json"
python3 - "$WORK" <<'PY'
import json, sys
d = json.load(open(f"{sys.argv[1]}/12-status.json"))
# 每个预约最多一笔出车，且不存在同一预约的第二次派车。
rsv = [x["reservation_id"] for x in d["drives"]]
assert len(rsv) == len(set(rsv)), "同一预约出现第二笔出车"
assert len(d["drives"]) == 2
PY
"$CLI" transport status > "$WORK/13-status.txt"
green "两份原件的司机复核均通过；调度台账只有两笔出车，不存在第二次派车"

echo
echo "全部运输调度演示通过。"
echo "检查目录：$WORK"
