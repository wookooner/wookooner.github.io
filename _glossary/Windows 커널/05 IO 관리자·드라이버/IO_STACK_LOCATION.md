---
title: "IO_STACK_LOCATION"
ko: "I/O 스택 위치"
kind: struct
aliases: ["_IO_STACK_LOCATION", "PIO_STACK_LOCATION", "IoControlCode", "InputBufferLength", "OutputBufferLength", "IO_STACK_LOCATION.Flags", "IrpSp", "IoStackLocation"]
summary: "IRP에 딸린 드라이버별 정보 칸(배열). 요청 종류(MajorFunction)와 종류별 인자(IOCTL 코드·버퍼 길이 등), 그리고 아래 드라이버가 끝났을 때 부를 완료 루틴을 담는다."
defined_in: "WDK 헤더 (wdm.h) · 공개 구조체"
related: ["[[IRP]]", "[[IOCTL]]", "[[Type3InputBuffer]]", "[[Device stack]]", "[[IoGetCurrentIrpStackLocation]]", "[[IoGetNextIrpStackLocation]]", "[[IoSetCompletionRoutine]]", "[[IoSkipCurrentIrpStackLocation]]", "[[IoCopyCurrentIrpStackLocationToNext]]", "[[DEVICE_OBJECT.StackSize]]", "[[MajorFunction]]"]
status: draft
---

## 한 줄 정의

IRP 하나에는 장치 스택 깊이(`DEVICE_OBJECT.StackSize`)만큼의 `IO_STACK_LOCATION` **배열**이 붙는다. 각 드라이버는 "자기 칸" 하나만 본다. 현재 칸은 `IoGetCurrentIrpStackLocation`, 아래 드라이버에게 줄 칸은 `IoGetNextIrpStackLocation`으로 꺼낸다.

## 주요 필드

- `MajorFunction` / `MinorFunction` — 요청 종류(IRP_MJ_*). 예: `IRP_MJ_DEVICE_CONTROL`, `IRP_MJ_READ`.
- `Flags`, `Control` — I/O 관리자용 플래그(예: `SL_PENDING_RETURNED`, 완료 루틴 호출 조건 `SL_INVOKE_ON_SUCCESS/ERROR/CANCEL`).
- `Parameters` — **union**. 요청 종류에 맞는 멤버만 의미가 있다.
  - `Parameters.DeviceIoControl.IoControlCode` / `.InputBufferLength` / `.OutputBufferLength` / `.Type3InputBuffer`([[Type3InputBuffer]]) — IOCTL.
  - `Parameters.Read.Length` / `.Write.Length` / `.ByteOffset` — 읽기·쓰기.
  - `Parameters.Create.SecurityContext` / `.Options` — CREATE.
- `DeviceObject` — 이 칸을 처리하는 장치([[DEVICE_OBJECT]]).
- `FileObject` — 요청이 들어온 파일 객체([[FILE_OBJECT]], 열린 핸들).
- `CompletionRoutine`([[IO_STACK_LOCATION.CompletionRoutine]]) / `Context` — **아래 드라이버가 완료한 뒤** 호출될 콜백과 그 인자. `IoSetCompletionRoutine`으로 "다음" 칸에 설정한다.

## 현재 칸 vs 다음 칸 (핵심)

- `IoGetCurrentIrpStackLocation(Irp)` — **내가 처리할** 칸.
- `IoGetNextIrpStackLocation(Irp)` — **아래 드라이버에게 넘길** 칸. `IoCallDriver`가 `CurrentLocation`을 하나 내려 이 칸을 현재 칸으로 만든다.
- 아래로 넘기는 세 가지 방식:
  - `IoCopyCurrentIrpStackLocationToNext` — 내 칸을 복사해 넘김(완료 루틴을 걸 때). → [[IoCopyCurrentIrpStackLocationToNext]]
  - `IoSkipCurrentIrpStackLocation` — 칸을 그대로 재사용(완료 루틴 없이 통과). → [[IoSkipCurrentIrpStackLocation]]
  - `IoSetCompletionRoutine` — 다음 칸에 완료 콜백 설치. → [[IoSetCompletionRoutine]]

## 보안에서 왜 중요한가

- `Parameters`의 길이·코드 값은 **사용자가 정한 값**이다. 실제 버퍼 크기와 맞는지 드라이버가 매번 검사해야 한다(미검사 → 풀 오버플로/정보 유출).
- METHOD_NEITHER에서는 `Type3InputBuffer`와 `IRP.UserBuffer`가 **유저 주소 그대로**다. 이 값을 두 번 읽으면 그 사이 다른 스레드가 바꿀 수 있다([[Double fetch]]). 한 번 읽어 커널 버퍼에 복사하고 그 복사본만 써야 한다.
- 완료 루틴은 보통 **임의 스레드 문맥 · ≤ DISPATCH_LEVEL**에서 돈다. 여기서 페이지 가능 메모리 접근·블로킹은 금지. `Context` 수명 관리 실수는 [[Use-after-free]]로 이어진다.
- 칸 개수는 `StackSize`로 고정된다([[DEVICE_OBJECT.StackSize]]). 스택 깊이를 넘겨 `IoGetNextIrpStackLocation`을 부르면 배열 밖을 건드린다.

## 확인 방법

- `!irp <주소>` — 그 IRP의 스택 위치를 전부(현재 칸 표시 포함) 보여준다.
- 배경: [_IO_STACK_LOCATION (wdm.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)
