---
title: "IOCTL"
ko: "I/O 제어 코드"
kind: concept
aliases: ["IOCTL code", "IOCTL 코드", "I/O Control code", "IoControl"]
summary: "I/O Control code. 사용자 모드가 드라이버에게 \"이 작업을 해 달라\"고 보내는 32비트 명령 번호."
related: ["[[CTL_CODE]]", "[[DeviceIoControl]]", "[[IRP_MJ_DEVICE_CONTROL]]", "[[Transfer type]]"]
status: draft
---

## 어떻게 쓰이나

- 사용자: `DeviceIoControl(hDevice, IOCTL코드, 입력버퍼, 입력길이, 출력버퍼, 출력길이, ...)`.
- 드라이버: [[IRP_MJ_DEVICE_CONTROL]] 루틴에서 `IoControlCode`로 분기.
- 코드는 [[CTL_CODE]] 매크로로 만든다. 하위 2비트가 [[Transfer type|버퍼 전달 방식]], 그 위 2비트(14~15)가 요구 접근 권한.

## 헷갈리는 점

- **드라이버 취약점의 최대 공급원.** 입력 길이 검사 누락 → [[Pool overflow]], 사용자 포인터를 그대로 사용 → [[Arbitrary read-write|Arbitrary read/write]], 출력 버퍼 미초기화 → [[Uninitialized memory|정보 누출]].
- IOCTL 요구 권한 비트가 `FILE_ANY_ACCESS`면, 장치를 연 누구나(읽기 권한도 없이) 보낼 수 있다.
