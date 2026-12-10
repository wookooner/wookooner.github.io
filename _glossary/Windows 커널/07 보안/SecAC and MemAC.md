---
title: "SecAC / MemAC"
ko: "보안 접근 검사 / 메모리 접근 검사"
kind: concept
aliases: ["SecAC", "MemAC", "Security Access Checking", "Memory Access Checking"]
summary: "PreviousMode(AccessMode) 하나가 함께 켜고 끄는 두 가지 검사. SecAC는 권한을, MemAC는 포인터가 사용자 영역인지를 본다(James Forshaw의 용어)."
defined_in: "Project Zero 2019-03 Access Mode Mismatch 글의 분류 (공식 API 이름 아님)"
related: ["[[PreviousMode]]", "[[Access check]]", "[[ProbeForRead]]", "[[MmUserProbeAddress]]", "[[SePrivilegeCheck]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- **SecAC**: [[Security Reference Monitor]] API(`SeAccessCheck`, [[SePrivilegeCheck]])가 하는 권한 검사. `AccessMode == KernelMode`면 자동 통과한다. → [[Access check]]
- **MemAC**: 사용자가 넘긴 포인터가 [[MmUserProbeAddress]]보다 아래인지 [[ProbeForRead]]/`ProbeForWrite`로 검사한다. KernelMode면 생략한다.
- 모든 API가 둘 다 하지는 않는다. `SeAccessCheck`는 인자가 이미 검사됐다고 가정하고, AccessMode는 검사를 건너뛸지 정하는 데만 쓴다.

## 헷갈리는 점

- 스레드에 값이 **하나**뿐이라 둘을 따로 끌 수 없다. 커널 버퍼를 넘기려고(MemAC 끄기) KernelMode를 쓰면 SecAC도 꺼진다. 이 불일치가 [[Access mode mismatch]]의 뿌리다.
- 원래 NT 설계가 이렇고, 호환성 때문에 둘로 나뉠 가능성은 낮다(Forshaw).

## 확인 방법

- 분석 대상 함수가 받은 `AccessMode`/`RequestorMode`가 권한 검사와 포인터 검사에 각각 어떻게 쓰이는지 따로 추적한다.
