---
title: "SYSTEM 계정"
ko: "LocalSystem"
kind: concept
aliases: ["LocalSystem", "NT AUTHORITY\\SYSTEM", "Local System"]
summary: "운영체제 자신이 쓰는 최고 권한 사용자 계정(NT AUTHORITY\\SYSTEM, SID S-1-5-18). 커널 권한과는 다르다."
related: ["[[SID]]", "[[Kernel mode]]", "[[Token stealing]]", "[[PPL]]", "[[System process]]"]
status: draft
---

## 어떻게 쓰이나

- 서비스(`services.exe` 아래 다수), `winlogon.exe`, `lsass.exe` 등이 SYSTEM으로 돈다.
- 대부분의 객체에 접근 가능하고 강력한 [[Privilege|특권]]을 가진다.
- 로컬 [[LPE|권한 상승]]의 목표는 보통 "SYSTEM 셸"이다. 커널 익스플로잇은 [[Token stealing]]으로 이를 얻는다.

## 헷갈리는 점

- **SYSTEM ≠ 커널 모드.** SYSTEM 프로세스도 사용자 모드다. 커널 코드를 실행하려면 드라이버 로드 등 별도 단계가 필요하고, [[DSE]]·[[HVCI]]가 막는다. → [[Kernel mode]]
- [[PPL]] 프로세스는 SYSTEM도 마음대로 열 수 없다.
- [[System process|System 프로세스(PID 4)]]와 SYSTEM 계정은 다른 개념이다(PID 4가 SYSTEM 계정으로 도는 것은 맞음).

## 확인 방법

- 명령: `whoami` → `nt authority\system`
