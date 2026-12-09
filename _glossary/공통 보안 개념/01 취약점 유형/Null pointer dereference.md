---
title: "Null pointer dereference"
ko: "널 포인터 역참조"
kind: bugclass
aliases: ["NULL dereference", "Null deref", "널 포인터 역참조", "NULL pointer"]
summary: "NULL 포인터를 따라가 읽거나 쓰는 버그. 현대 Windows 커널에서는 보통 BSOD(서비스 거부)로 끝난다."
related: ["[[ExAllocatePool2]]", "[[SystemBuffer]]", "[[Bug check]]"]
status: draft
---

## 어떻게 쓰이나

- 흔한 원인: 할당 실패(`ExAllocatePool2`가 `NULL`)를 검사하지 않음, 길이 0일 때 [[SystemBuffer]]가 `NULL`, 선택적 포인터 처리 누락.
- Windows 8부터 사용자 모드가 NULL 페이지(주소 0 근처)를 할당할 수 없게 막아서, 옛날처럼 0번지에 가짜 데이터를 두는 공격이 대부분 불가능해졌다.

## 헷갈리는 점

- "NULL + 큰 오프셋" 접근은 0번지가 아닌 다른 주소가 될 수 있다. 오프셋이 사용자 제어면 더 위험하다.
- 프로그램 적격성: 많은 버그바운티에서 로컬 DoS(BSOD)만 되는 버그는 낮게 평가되거나 제외된다. 대상 프로그램 정의를 확인한다.
