---
title: "파스 루틴 (Parse procedure)"
ko: "Parse procedure"
kind: concept
aliases: ["Parse procedure", "ParseProcedure", "Parse routine", "파스 루틴", "IopParseDevice", "IopParseFile", "ObpParseSymbolicLink", "CmpParseKey"]
summary: "객체 타입마다 등록된 콜백. 이름 조회 중 그 타입의 객체를 만나면 남은 경로를 넘겨받아 실제 열기를 처리한다."
defined_in: "OBJECT_TYPE_INITIALIZER의 ParseProcedure 필드 (빌드에 따라 ParseProcedureEx)"
related: ["[[OBJECT_TYPE]]", "[[ObOpenObjectByName]]", "[[Symbolic link]]", "[[IRP]]", "[[IO Manager]]", "[[ACCESS_STATE]]"]
status: draft
---

## 어떻게 쓰이나

- `\Device\HarddiskVolume3\Users\a.txt`를 열면 Object Manager는 `\Device\HarddiskVolume3`(Device 객체)까지만 찾는다. 남은 `\Users\a.txt`는 Device 타입의 파스 루틴 **`IopParseDevice`**에 넘긴다.
- `IopParseDevice`는 장치 traverse 검사 등을 한 뒤 [[IRP]](`IRP_MJ_CREATE`)를 만들어 드라이버를 부른다. 이때 받은 `AccessMode`가 `Irp->RequestorMode`가 된다.
- 심볼릭 링크 타입은 `ObpParseSymbolicLink`가 맡는다. 이름을 대상 경로로 바꾸고 `STATUS_REPARSE`로 조회를 다시 시작한다. 레지스트리 키는 `CmpParseKey`.

## 헷갈리는 점

- 파스 루틴은 호출자가 넘긴 `AccessMode`를 그대로 받는다. `IO_NO_PARAMETER_CHECKING` 때문에 KernelMode가 되면 이 단계의 검사가 모두 꺼진다. → [[Access mode mismatch]]
- Object Manager 쪽 파스 루틴(심볼릭 링크 등)은 `IO_FORCE_ACCESS_CHECK`를 모른다. 그 플래그는 ParseContext 안의 IO 전용 정보다.

## 확인 방법

- `!object \ObjectTypes\Device` → `dt nt!_OBJECT_TYPE <주소> TypeInfo.` 에서 파스 루틴 필드 확인.
