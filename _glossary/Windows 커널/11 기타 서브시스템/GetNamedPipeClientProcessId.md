---
title: "GetNamedPipeClientProcessId"
ko: "파이프 클라이언트 PID 조회 API"
kind: function
aliases: ["GetNamedPipeClientSessionId", "GetNamedPipeClientComputerName", "GetNamedPipeServerProcessId"]
summary: "이름 있는 파이프 서버가 연결된 클라이언트의 PID를 묻는 Win32 API. NPFS가 연결 때 기록해 둔 값을 돌려준다."
defined_in: 'kernel32.dll (winbase.h), Windows Vista 이상'
related: ["[[Named pipe]]", "[[PID]]", "[[Initiator and Receiver]]", "[[Impersonation]]", "[[NtFsControlFile]]"]
status: draft
---

## 어떻게 쓰이나

- 파이프 핸들에 FSCTL을 보내 NPFS가 들고 있는 연결 정보(클라이언트 PID·세션 ID·컴퓨터 이름)를 읽는다. → [[NtFsControlFile]]

## 헷갈리는 점

- 돌려주는 값은 NPFS가 연결 때 기록한 값일 뿐이다. 원문에 따르면 NPFS는 `RequestorMode == KernelMode`인 열기 요청에서는 EA로 들어온 클라이언트 정보를 받아 준다(원래 SMB 드라이버용 기능). 그래서 이 값으로 보안 판단을 하면 안 된다.
- 클라이언트가 누구인지 확인하려면 [[Impersonation|가장]]으로 토큰을 보는 편이 맞다.

## 확인 방법

- 파이프 서버 코드가 이 API 결과를 권한 판단에 쓰는지 본다.
