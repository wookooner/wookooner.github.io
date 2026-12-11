---
title: "IRP"
ko: "I/O 요청 패킷"
kind: struct
aliases: ["_IRP", "PIRP", "I/O Request Packet", "IoCallDriver"]
summary: "I/O Request Packet. I/O 요청 하나를 담아 드라이버 사이를 오가는 구조체."
defined_in: "WDK 헤더 (wdm.h) · 공개 구조체"
related: ["[[IO_STACK_LOCATION]]", "[[IoCompleteRequest]]", "[[SystemBuffer]]", "[[MajorFunction]]", "[[IO Manager]]", "[[IoGetCurrentIrpStackLocation]]"]
status: draft
---

## 어떻게 쓰이나

- [[IO Manager]]가 만든다. 장치 스택의 드라이버마다 [[IO_STACK_LOCATION]]이 하나씩 딸려 있다.
- 주요 필드: `AssociatedIrp.SystemBuffer`([[SystemBuffer]]), `UserBuffer`, `MdlAddress`([[MDL]]), `IoStatus`([[IO_STATUS_BLOCK]]), `RequestorMode`([[PreviousMode|요청자 모드]]).
- 현재 드라이버 몫의 정보는 `IoGetCurrentIrpStackLocation(Irp)`로 꺼낸다.
- 처리가 끝나면 `Irp->IoStatus`를 채우고 [[IoCompleteRequest]].
- 아래 드라이버로 넘길 때는 `IoCallDriver`.

## 헷갈리는 점

- IRP를 완료한 뒤에는 그 IRP를 다시 건드리면 안 된다(이미 해제됐을 수 있음 → [[Use-after-free]]).
- `STATUS_PENDING`을 돌려줄 때는 `IoMarkIrpPending`을 먼저 불러야 한다.

## 확인 방법

- `!irp <주소>`
