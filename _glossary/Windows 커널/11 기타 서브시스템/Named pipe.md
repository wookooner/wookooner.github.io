---
title: "이름 있는 파이프"
ko: "Named pipe"
kind: concept
aliases: ["Named pipe", "npfs.sys", "CreateNamedPipe", "\\\\.\\pipe\\", "NPFS", "Named Pipe File System"]
summary: "이름으로 찾아 연결하는 프로세스 간 통신 통로. \\\\.\\pipe\\이름 형식이며 커널에서는 npfs.sys 파일 시스템이 처리한다."
defined_in: "npfs.sys · Win32 API"
related: ["[[Impersonation]]", "[[ALPC]]", "[[CreateFile]]", "[[Pool spray]]", "[[GetNamedPipeClientProcessId]]"]
status: draft
---

## 어떻게 쓰이나

- 서버: `CreateNamedPipe(L"\\\\.\\pipe\\name", ...)` → `ConnectNamedPipe`. 클라이언트: [[CreateFile]]로 같은 이름을 연다.
- 커널 경로: `\Device\NamedPipe\name` (Named Pipe File System, `npfs.sys`).
- 서버는 `ImpersonateNamedPipeClient`로 접속한 클라이언트를 [[Impersonation|가장]]할 수 있다.

## 헷갈리는 점

- 권한 높은 클라이언트(SYSTEM 서비스)를 공격자 파이프에 접속시키고 가장하는 기법이 [[LPE]] 글에 자주 나온다(`SeImpersonatePrivilege` 필요). → [[Privilege]]
- 같은 이름을 먼저 만들어 가로채는 "파이프 선점" 문제가 있다. 서버는 `FILE_FLAG_FIRST_PIPE_INSTANCE`로 막는다.
- 파이프 객체의 속성 데이터가 커널 풀에 할당된다는 점이 공개 익스플로잇 연구에서 [[Pool spray]] 재료로 언급된다.

## 확인 방법

- PowerShell: `Get-ChildItem \\.\pipe\`
