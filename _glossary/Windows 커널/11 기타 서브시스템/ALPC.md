---
title: "ALPC"
ko: "고급 로컬 프로시저 호출"
kind: component
aliases: ["Advanced Local Procedure Call", "LPC", "RPC Control", "NtAlpcSendWaitReceivePort"]
summary: "Advanced Local Procedure Call. 같은 컴퓨터 안의 프로세스끼리 메시지를 주고받는 빠른 커널 IPC. 로컬 RPC의 바탕."
defined_in: "ntoskrnl.exe · 비공개 API"
related: ["[[Impersonation]]", "[[Named pipe]]", "[[Object namespace]]"]
status: draft
---

## 어떻게 쓰이나

- 서버가 이름 있는 포트(예: `\RPC Control\…`)를 만들고, 클라이언트가 연결해 메시지를 보낸다.
- 로컬 RPC(`ncalrpc`), CSRSS·LSASS 등 시스템 구성요소 사이 통신이 ALPC를 쓴다.
- 커널 시스템 콜: `NtAlpcCreatePort`, `NtAlpcConnectPort`, `NtAlpcSendWaitReceivePort`. 문서화되지 않은 내부 API다.

## 헷갈리는 점

- 메시지 속성(보안 문맥, 공유 뷰, 핸들 전달)이 복잡해서 커널 버그가 나온 이력이 있다.
- 서버는 클라이언트를 [[Impersonation|가장]]할 수 있다. 권한 높은 서비스의 RPC 인터페이스는 [[LPE]] 분석의 단골 대상이다.
- 옛 LPC의 후속이다.

## 확인 방법

- [[WinObj]]의 `\RPC Control`; WinDbg `!alpc`
