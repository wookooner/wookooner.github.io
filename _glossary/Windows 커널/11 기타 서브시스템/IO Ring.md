---
title: "I/O Ring"
ko: "I/O 링 (Windows 11)"
kind: component
aliases: ["IoRing", "I/O Ring", "IORING_OBJECT", "CreateIoRing"]
summary: "Windows 11에 추가된 비동기 I/O 인터페이스. 요청 여러 개를 공유 링 버퍼에 쌓아 한 번에 제출한다(Linux io_uring과 비슷)."
defined_in: "ntoskrnl.exe · kernelbase.dll API"
related: ["[[Double fetch]]", "[[Arbitrary read-write]]", "[[Section object]]"]
status: draft
---

## 어떻게 쓰이나

- 사용자 모드 API: `CreateIoRing`, `BuildIoRingReadFile`, `BuildIoRingRegisterBuffers`, `SubmitIoRing`.
- 커널 객체 `_IORING_OBJECT`와, 사용자·커널이 함께 보는 제출/완료 큐가 있다.
- Windows 11 21H2부터 들어왔고, 빌드마다 기능이 늘었다.

## 헷갈리는 점

- 사용자와 커널이 메모리를 공유하는 구조라 [[Double fetch]] 같은 문제가 생기기 쉽다.
- 공개 연구에서 커널 쓰기 취약점을 강력한 읽기·쓰기로 바꾸는 데 쓰인 사례가 알려졌고, 이후 빌드에 완화가 들어갔다(버전별 확인 필요).

## 확인 방법

- `dt nt!_IORING_OBJECT`
