---
title: "Security Reference Monitor"
ko: "보안 참조 모니터"
kind: component
aliases: ["SRM", "보안 참조 모니터"]
summary: "커널에서 접근 검사와 특권 검사를 수행하는 실행부 구성요소. 함수 접두사 Se."
defined_in: "ntoskrnl.exe · Se* 함수"
related: ["[[TOKEN]]", "[[Access check]]", "[[Security descriptor]]", "[[Privilege]]"]
status: draft
---

## 어떻게 쓰이나

- 객체를 열 때 [[TOKEN|토큰]]과 대상의 [[Security descriptor|보안 설명자]]를 비교한다 → [[Access check]] (`SeAccessCheck`).
- [[Privilege|특권]] 확인(`SePrivilegeCheck`, `SeSinglePrivilegeCheck`)과 감사(auditing)도 맡는다.
- 사용자 모드 쪽 짝은 `lsass.exe`(로그온·토큰 생성 정책).

## 헷갈리는 점

- 접근 검사는 **핸들을 열 때** 한 번 일어난다. 이후 핸들 사용 시에는 저장된 허용 권한(GrantedAccess)만 본다.
