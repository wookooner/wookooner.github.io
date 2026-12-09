---
title: "System call"
ko: "시스템 콜"
kind: concept
aliases: ["syscall", "시스템 콜", "시스템 호출", "Native API"]
summary: "사용자 모드 코드가 커널 기능을 요청하는 공식 통로. x64에서는 syscall 명령으로 커널 모드에 진입한다."
related: ["[[KiSystemCall64]]", "[[SSDT]]", "[[ntdll.dll]]", "[[Nt vs Zw]]", "[[PreviousMode]]"]
status: draft
---

## 어떻게 쓰이나

- 흐름: `CreateFileW`(kernel32) → `NtCreateFile`(ntdll 스텁) → `syscall` 명령 → [[KiSystemCall64]] → [[SSDT]]에서 번호로 찾은 커널 `NtCreateFile`.
- ntdll 스텁은 대략 `mov r10, rcx` / `mov eax, <번호>` / `syscall` 형태. `eax`의 번호가 시스템 콜 번호(SSN).
- 진입 시 스레드의 [[PreviousMode]]가 UserMode로 기록되고, 커널은 인자를 신뢰하지 않고 검사한다. → [[ProbeForRead]]
- GUI 관련 시스템 콜(`NtUser*`, `NtGdi*`)은 [[win32k.sys]]로 간다.

## 헷갈리는 점

- 시스템 콜 번호는 Windows 빌드마다 바뀐다. 번호를 하드코딩하지 말 것.
- Win32 API 이름(`CreateFile`)과 Native API 이름(`NtCreateFile`)은 다르다. 커널 쪽 이름은 Native API 쪽.
- 커널 안에서 `Zw*`를 부르는 것도 시스템 콜 경로를 탄다. → [[Nt vs Zw]]

## 확인 방법

- WinDbg: `u ntdll!NtCreateFile` (스텁 확인), `rdmsr c0000082` (진입점 주소, [[MSR]])
