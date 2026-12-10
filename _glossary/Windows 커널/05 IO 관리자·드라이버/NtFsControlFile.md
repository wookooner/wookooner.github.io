---
title: "NtFsControlFile"
ko: "파일 시스템 제어 요청"
kind: function
aliases: ["ZwFsControlFile", "FSCTL", "FSCTL code", "IRP_MJ_FILE_SYSTEM_CONTROL", "FSCTL_SET_REPARSE_POINT"]
summary: "파일 시스템(또는 장치) 드라이버에 FSCTL 코드로 제어 명령을 보내는 시스템 서비스. IRP_MJ_FILE_SYSTEM_CONTROL IRP가 된다."
defined_in: "ntoskrnl.exe · 시스템 서비스 (ZwFsControlFile은 ntifs.h)"
related: ["[[DeviceIoControl]]", "[[IOCTL]]", "[[CTL_CODE]]", "[[Reparse point]]", "[[File system driver]]", "[[Nt vs Zw]]"]
status: draft
---

## 어떻게 쓰이나

- 사용자 모드 `DeviceIoControl`은 코드의 장치 종류가 `FILE_DEVICE_FILE_SYSTEM`이면 `NtFsControlFile`로, 아니면 `NtDeviceIoControlFile`로 보낸다.
- FSCTL 코드도 [[CTL_CODE]] 매크로로 만든다. 예: `FSCTL_SET_REPARSE_POINT`(→ [[Reparse point]]).
- 원문 예시: 사용자 앱이 `NtFsControlFile`로 드라이버를 부르면 드라이버 안에서 PreviousMode = UserMode. 그 드라이버가 `ZwOpenFile`을 부르면 KernelMode로 바뀐다. → [[Nt vs Zw]]

## 헷갈리는 점

- IOCTL(`IRP_MJ_DEVICE_CONTROL`)과 비슷하지만 주요 함수가 다르다(`IRP_MJ_FILE_SYSTEM_CONTROL`). 핸들러도 따로 등록한다.

## 확인 방법

- `!drvobj <드라이버> 2`에서 `IRP_MJ_FILE_SYSTEM_CONTROL` 항목 확인.
