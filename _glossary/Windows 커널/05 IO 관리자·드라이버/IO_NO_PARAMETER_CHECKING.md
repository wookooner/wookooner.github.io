---
title: "IO_NO_PARAMETER_CHECKING"
ko: "매개변수 검사 생략 플래그"
kind: constant
aliases: ["INPC"]
summary: "IoCreateFile Options 플래그. 인자(포인터) 검사를 건너뛰게 하지만, 실제로는 AccessMode를 KernelMode로 바꿔서 보안 검사까지 꺼 버린다."
defined_in: "WDK 헤더 (wdm.h) · IoCreateFile의 Options 인자"
related: ["[[IoCreateFile]]", "[[IO_FORCE_ACCESS_CHECK]]", "[[SecAC and MemAC]]", "[[ProbeForRead]]", "[[OBJECT_ATTRIBUTES]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- 문서상 목적: 사용자 요청을 처리하던 스레드(PreviousMode = UserMode)에서 커널 버퍼 주소를 넘겨도 IO Manager가 프로브하다 실패하지 않게 한다. 즉 MemAC 끄기.
- 실제 구현(`IopCreateFile`): 이 플래그가 있으면 `AccessMode = KernelMode`로 [[ObOpenObjectByName]]에 넘긴다. → **SecAC도 같이 꺼진다.** → [[SecAC and MemAC]]
- 잘못된 플래그 조합 확인 같은 매개변수 검증도 대부분 꺼진다. 플래그 검사만 다시 켜는 `IO_CHECK_CREATE_PARAMETERS`(문서 부족)가 따로 있다.

## 헷갈리는 점

- 스레드의 PreviousMode는 그대로다. **넘기는 AccessMode 값만** KernelMode가 된다. 그래서 [[IRP]]의 `RequestorMode`도 KernelMode가 된다.
- `IoCreateFileEx`/`FltCreateFile*`는 이 플래그를 항상 켠다. → [[IoCreateFile]]
- 되돌리려면 `OBJ_FORCE_ACCESS_CHECK`를 쓴다(→ [[OBJECT_ATTRIBUTES]]). [[IO_FORCE_ACCESS_CHECK]]만으로는 부족하다.
