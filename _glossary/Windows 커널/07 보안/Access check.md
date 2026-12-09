---
title: "접근 검사"
ko: "Access check"
kind: concept
aliases: ["Access check", "SeAccessCheck", "접근 제어 검사"]
summary: "객체를 열 때 토큰과 보안 설명자를 비교해 요청한 권한을 줄지 결정하는 과정. 커널 함수 SeAccessCheck."
related: ["[[TOKEN]]", "[[Security descriptor]]", "[[Integrity level]]", "[[Privilege]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- 순서(요약): [[Integrity level|무결성]] 검사 → 특정 [[Privilege|특권]](예: 백업 특권) 확인 → DACL의 ACE를 순서대로 보며 허용/거부 → 결과 GrantedAccess.
- [[Object Manager]]가 핸들을 열 때 [[Security Reference Monitor]]에 요청한다.
- 결과 GrantedAccess가 [[HANDLE_TABLE|핸들 테이블]] 항목에 저장된다.

## 헷갈리는 점

- **검사는 핸들을 열 때만** 일어난다. 이후 핸들 사용 시에는 저장된 GrantedAccess만 확인한다.
- 커널 모드 요청(`PreviousMode == KernelMode`)은 접근 검사를 건너뛸 수 있다. 사용자 요청을 대신 처리하는 드라이버가 이걸 잘못 쓰면 [[Access mode mismatch]].
- `SeAccessCheck`를 드라이버가 직접 부르는 경우는 드물고, 보통 Object Manager가 대신 한다.
