---
title: "IO_STACK_LOCATION"
ko: "I/O 스택 위치"
kind: struct
aliases: ["_IO_STACK_LOCATION", "PIO_STACK_LOCATION", "IoControlCode", "InputBufferLength", "OutputBufferLength", "IO_STACK_LOCATION.Flags"]
summary: "IRP에 딸린 드라이버별 정보 칸. 요청 종류(MajorFunction)와 종류별 인자(IOCTL 코드, 버퍼 길이 등)를 담는다."
defined_in: "WDK 헤더 (wdm.h) · 공개 구조체"
related: ["[[IRP]]", "[[IOCTL]]", "[[Type3InputBuffer]]", "[[Device stack]]"]
status: draft
---

## 어떻게 쓰이나

- `PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);`
- `stack->MajorFunction`, `stack->MinorFunction` — 요청 종류.
- IOCTL일 때: `stack->Parameters.DeviceIoControl.IoControlCode`, `.InputBufferLength`, `.OutputBufferLength`, `.Type3InputBuffer`([[Type3InputBuffer]]).
- 읽기/쓰기일 때: `Parameters.Read.Length`, `Parameters.Write.Length`.
- `stack->FileObject` — 이 요청이 들어온 파일 객체(열린 핸들).

## 헷갈리는 점

- `Parameters`는 union이다. 요청 종류에 맞는 멤버만 의미가 있다.
- 길이 값은 사용자가 정한 값이다. 실제 버퍼 크기와 맞는지 드라이버가 검사해야 한다.

## 확인 방법

- `!irp <주소>` (스택 위치 모두 표시)
