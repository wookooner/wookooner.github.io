---
title: "ObOpenObjectByName"
ko: "이름으로 객체 열기"
kind: function
aliases: ["ObpLookupObjectName"]
summary: "OBJECT_ATTRIBUTES의 이름으로 객체를 찾아 열고 핸들을 만드는 Object Manager 함수. 넘겨받은 AccessMode가 검사 여부를 정한다."
defined_in: "ntoskrnl.exe (Object Manager)"
related: ["[[Object Manager]]", "[[OBJECT_ATTRIBUTES]]", "[[Parse procedure]]", "[[IoCreateFile]]", "[[ACCESS_STATE]]", "[[PreviousMode]]"]
status: draft
---

## 어떻게 쓰이나

- 인자: `ObjectAttributes`, `ObjectType`(예: `IoFileObjectType`), **`AccessMode`**, `AccessState`([[ACCESS_STATE]]), `DesiredAccess`, `ParseContext`, 출력 `Handle`.
- 내부의 `ObpLookupObjectName`이 [[Object namespace]]를 따라 이름을 찾는다. 파스 루틴이 있는 객체(장치, 심볼릭 링크, 레지스트리 키 등)를 만나면 남은 이름을 그쪽에 넘긴다. → [[Parse procedure]]
- 파일 열기 경로: `IopCreateFile` → `ObOpenObjectByName`(File 타입) → 장치의 파스 루틴 `IopParseDevice`. → [[IoCreateFile]]

## 헷갈리는 점

- 인자 처리는 넘겨받은 `AccessMode` 기준이다. 그 다음 `ObpLookupObjectName`이 `OBJ_FORCE_ACCESS_CHECK`를 보고, 켜져 있으면 AccessMode를 **UserMode로 되돌린다**. → [[OBJECT_ATTRIBUTES]]
- `IO_FORCE_ACCESS_CHECK`는 여기서 보지 않는다. ParseContext에 실려 IO Manager로 넘어갈 뿐이다. → [[IO_FORCE_ACCESS_CHECK]]

## 확인 방법

- `bp nt!ObpLookupObjectName` 후 `kb`로 호출 경로와 AccessMode 인자 확인.
