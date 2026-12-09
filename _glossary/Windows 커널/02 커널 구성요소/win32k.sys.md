---
title: "win32k.sys"
ko: "Win32 커널 모드 드라이버"
kind: file
aliases: ["win32k", "win32kbase.sys", "win32kfull.sys"]
summary: "창 관리(USER)와 그래픽(GDI)의 커널 모드 부분. GUI 시스템 콜을 처리하는 큰 드라이버."
defined_in: "C:\\Windows\\System32\\win32k*.sys"
related: ["[[SSDT]]", "[[System call]]", "[[Session]]", "[[Use-after-free]]"]
status: draft
---

## 어떻게 쓰이나

- Windows 10부터 `win32kbase.sys`, `win32kfull.sys`로 나뉘고 `win32k.sys`는 진입부 역할.
- `NtUser*`, `NtGdi*` 시스템 콜이 여기로 온다(Shadow [[SSDT]]).
- 세션마다 따로 매핑된다. → [[Session]]

## 헷갈리는 점

- 공격 표면이 매우 커서 역사적으로 [[LPE|권한 상승]] 취약점([[Use-after-free|UAF]] 등)이 많이 나왔다. 그래서 브라우저 샌드박스는 win32k 시스템 콜을 막는 경우가 많다.

## 확인 방법

- WinDbg: `lm m win32k*`
