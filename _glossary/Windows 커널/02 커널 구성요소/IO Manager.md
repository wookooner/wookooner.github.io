---
title: "I/O Manager"
ko: "I/O 관리자"
kind: component
aliases: ["I/O Manager", "I/O 관리자", "IO 관리자"]
summary: "응용 프로그램의 I/O 요청을 IRP로 만들어 드라이버에 전달하고 완료를 관리하는 실행부 구성요소. 함수 접두사 Io."
defined_in: "ntoskrnl.exe · Io* 함수"
related: ["[[IRP]]", "[[DRIVER_OBJECT]]", "[[DEVICE_OBJECT]]", "[[IOCTL]]", "[[Device stack]]"]
status: draft
---

## 어떻게 쓰이나

- `ReadFile`, `DeviceIoControl` 같은 요청 → I/O Manager가 [[IRP]]를 만든다 → 대상 [[DEVICE_OBJECT|장치 객체]]의 드라이버 [[MajorFunction|디스패치 루틴]] 호출.
- 드라이버를 [[DRIVER_OBJECT]], 장치를 [[DEVICE_OBJECT]]로 표현한다.
- 버퍼 전달 방식([[Transfer type|METHOD_BUFFERED 등]])에 따라 사용자 버퍼를 복사하거나 [[MDL]]로 잠그거나 그대로 넘긴다.

## 헷갈리는 점

- 드라이버 취약점 분석의 대부분이 I/O Manager가 넘겨주는 값(IOCTL 코드, 버퍼, 길이)을 드라이버가 어떻게 믿는지에서 나온다. → [[IOCTL]]
