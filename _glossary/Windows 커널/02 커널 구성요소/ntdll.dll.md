---
title: "ntdll.dll"
ko: "Native API 사용자 모드 라이브러리"
kind: file
aliases: ["ntdll"]
summary: "사용자 모드의 가장 아래층 DLL. 시스템 콜 스텁(Nt*/Zw*)과 런타임(Rtl*), 로더(Ldr*)가 들어 있다."
defined_in: "C:\\Windows\\System32\\ntdll.dll"
related: ["[[System call]]", "[[Nt vs Zw]]"]
status: draft
---

## 어떻게 쓰이나

- 모든 사용자 프로세스에 가장 먼저 로드된다.
- `kernel32.dll`/`kernelbase.dll`의 Win32 API는 결국 ntdll의 `Nt*` 스텁을 불러 [[System call|시스템 콜]]을 한다.

## 헷갈리는 점

- ntdll은 사용자 모드다. 커널의 `NtCreateFile`(ntoskrnl)과 ntdll의 `NtCreateFile`(스텁)은 이름만 같다.
