---
title: "IO_STACK_LOCATION.Parameters.DeviceIoControl"
ko: "IOCTL 인자 묶음"
kind: "field"
aliases: ["Parameters.DeviceIoControl", "DeviceIoControl"]
summary: "IRP_MJ_DEVICE_CONTROL일 때 쓰는 Parameters union 멤버. IOCTL 코드와 입·출력 버퍼 길이, NEITHER용 입력 주소를 담는다."
defined_in: "IO_STACK_LOCATION 구조체의 멤버"
related: ["[[IO_STACK_LOCATION]]", "[[IOCTL]]", "[[Type3InputBuffer]]", "[[Double fetch]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

- `IoControlCode` — IOCTL 코드. 버퍼 전달 방식(METHOD_*)이 하위 2비트에 인코딩돼 있다.
- `InputBufferLength` / `OutputBufferLength` — 호출자가 준 길이(신뢰 불가, 검사 필수).
- `Type3InputBuffer` — METHOD_NEITHER에서 입력 버퍼의 **유저 주소**([[Type3InputBuffer]]).

## 헷갈리는 점

- `Parameters`는 union이다. IRP_MJ_DEVICE_CONTROL이 아닐 때 이 멤버를 읽으면 쓰레기값이다.
- 길이·주소를 핸들러에서 여러 번 읽으면 [[Double fetch]]. 한 번 읽어 커널 버퍼에 복사해 쓴다.

## 확인 방법

- `!irp <주소>`의 현재 스택 위치 항목에서 IoControlCode·길이를 확인한다.
