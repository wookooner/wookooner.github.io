---
title: "가장 (Impersonation)"
ko: "Impersonation"
kind: concept
aliases: ["Impersonation", "Impersonation token", "가장 토큰", "ImpersonateNamedPipeClient", "SeImpersonateClientEx"]
summary: "서버 스레드가 잠시 클라이언트의 토큰을 입고 그 사용자 권한으로 일하는 것."
related: ["[[TOKEN]]", "[[Privilege]]", "[[Named pipe]]", "[[ETHREAD]]"]
status: draft
---

## 어떻게 쓰이나

- 스레드에 가장 토큰이 붙으면 접근 검사는 프로세스 토큰 대신 그 토큰으로 한다.
- 가장 수준: Anonymous, Identification(신원만 확인), Impersonation(로컬 자원 접근), Delegation(원격까지).
- 사용자 모드 API: `ImpersonateNamedPipeClient`, `ImpersonateLoggedOnUser`, `RpcImpersonateClient`. 커널: `SeImpersonateClientEx`, `PsImpersonateClient`.

## 헷갈리는 점

- `SeImpersonatePrivilege`를 가진 서비스 계정이 SYSTEM 토큰을 가장할 수 있게 되면 SYSTEM 권한을 얻는다("Potato" 계열 기법). 그래서 이 특권은 권한 상승 분석에서 중요하다. → [[Privilege]]
- Identification 수준 토큰으로는 자원에 접근할 수 없다. 수준 검사를 빠뜨린 코드가 버그가 된다.
- 커널 드라이버가 사용자 요청을 처리할 때 "요청한 사용자"의 보안 문맥을 잃지 않는 것이 중요하다.

## 확인 방법

- WinDbg: `!thread`(가장 토큰 표시), `!token`
