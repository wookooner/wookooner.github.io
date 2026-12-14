---
title: "IRP"
ko: "I/O 요청 패킷"
kind: struct
aliases: ["_IRP", "PIRP", "I/O Request Packet"]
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

## 공식 레퍼런스 (Microsoft Learn)

> The IRP structure is a partially opaque structure that represents an I/O request packet.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

### 필드

- [[IRP.Type|Type]] — IRP 유형
- [[IRP.Size|Size]] — IRP 크기
- [[IRP.MdlAddress|MdlAddress]]
- [[IRP.Flags|Flags]] — IRP 플래그
- [[IRP.AssociatedIrp|AssociatedIrp]] — 연관 IRP 공용체
- [[IRP.AssociatedIrp.MasterIrp|AssociatedIrp.MasterIrp]]
- [[IRP.AssociatedIrp.IrpCount|AssociatedIrp.IrpCount]] — IRP 개수
- [[SystemBuffer|AssociatedIrp.SystemBuffer]]
- [[IRP.ThreadListEntry|ThreadListEntry]] — 스레드 목록 항목
- [[IRP.IoStatus|IoStatus]]
- [[IRP.RequestorMode|RequestorMode]]
- [[IRP.PendingReturned|PendingReturned]]
- [[IRP.StackCount|StackCount]] — 스택 수
- [[IRP.CurrentLocation|CurrentLocation]] — 현재 위치
- [[IRP.Cancel|Cancel]]
- [[IRP.CancelIrql|CancelIrql]]
- [[IRP.ApcEnvironment|ApcEnvironment]] — APC 환경
- [[IRP.AllocationFlags|AllocationFlags]] — 할당 플래그
- [[IRP.UserIosb|UserIosb]] — 사용자 IOSB
- [[IRP.IoRingContext|IoRingContext]] — IoRing 컨텍스트
- [[IRP.UserEvent|UserEvent]]
- [[IRP.Overlay|Overlay]] — Overlay 공용체
- [[IRP.Overlay.AsynchronousParameters|Overlay.AsynchronousParameters]] — 비동기 매개변수
- [[IRP.Overlay.AsynchronousParameters.UserApcRoutine|Overlay.AsynchronousParameters.UserApcRoutine]] — 사용자 APC 루틴
- [[IRP.Overlay.AsynchronousParameters.IssuingProcess|Overlay.AsynchronousParameters.IssuingProcess]] — 요청 발행 프로세스
- [[IRP.Overlay.AsynchronousParameters.UserApcContext|Overlay.AsynchronousParameters.UserApcContext]] — 사용자 APC 컨텍스트
- [[IRP.Overlay.AsynchronousParameters.IoRing|Overlay.AsynchronousParameters.IoRing]] — IoRing
- [[IRP.Overlay.AllocationSize|Overlay.AllocationSize]] — 할당 크기
- [[IRP.CancelRoutine|CancelRoutine]]
- [[IRP.UserBuffer|UserBuffer]]
- [[IRP.Tail|Tail]] — Tail 공용체
- [[IRP.Tail.Overlay|Tail.Overlay]] — Tail Overlay
- [[IRP.Tail.Overlay.DeviceQueueEntry|Tail.Overlay.DeviceQueueEntry]] — 장치 큐 항목
- [[IRP.Tail.Overlay.DriverContext|Tail.Overlay.DriverContext]] — 드라이버 컨텍스트
- [[IRP.Tail.Overlay.Thread|Tail.Overlay.Thread]] — 호출자 스레드 TCB
- [[IRP.Tail.Overlay.AuxiliaryBuffer|Tail.Overlay.AuxiliaryBuffer]] — 시스템 내부 예약
- [[IRP.Tail.Overlay.ListEntry|Tail.Overlay.ListEntry]] — IRP 연결용 리스트 항목
- [[IRP.Tail.Overlay.CurrentStackLocation|Tail.Overlay.CurrentStackLocation]] — 시스템 내부 예약
- [[IRP.Tail.Overlay.PacketType|Tail.Overlay.PacketType]] — 시스템 내부 예약
- [[IRP.Tail.Overlay.OriginalFileObject|Tail.Overlay.OriginalFileObject]] — 시스템 내부 예약
- [[IRP.Tail.Apc|Tail.Apc]] — 시스템 내부 예약
- [[IRP.Tail.CompletionKey|Tail.CompletionKey]] — 시스템 내부 예약

### 출처

- Microsoft Learn: [IRP](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)
