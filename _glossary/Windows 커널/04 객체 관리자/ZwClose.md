---
title: "ZwClose"
ko: "핸들 닫기"
kind: function
aliases: ["NtClose"]
summary: "핸들을 닫는 커널 함수. 사용자 모드 CloseHandle에 해당한다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[HANDLE]]", "[[ObDereferenceObject]]", "[[Nt vs Zw]]"]
status: draft
---

## 어떻게 쓰이나

- `NTSTATUS ZwClose(HANDLE Handle);`
- `Zw*Open*`/`Zw*Create*`로 연 핸들은 다 쓰면 닫는다. 객체 포인터 참조는 [[ObDereferenceObject]]로 따로 내린다.

## 헷갈리는 점

- 핸들 닫기(ZwClose)와 참조 내리기(ObDereferenceObject)는 다른 일이다. 핸들을 닫아도 포인터 참조를 들고 있으면 객체는 살아 있다.
- 커널 핸들은 그 핸들을 만든 문맥과 상관없이 닫을 수 있지만, 사용자 프로세스 핸들은 그 프로세스 문맥에서만 의미가 있다. → [[HANDLE]]
