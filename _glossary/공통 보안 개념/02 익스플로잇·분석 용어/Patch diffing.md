---
title: "Patch diffing"
ko: "패치 비교 분석"
kind: concept
aliases: ["Binary diffing", "Patch diff", "BinDiff", "Diaphora", "1-day analysis", "패치 디핑"]
summary: "보안 업데이트 전후의 바이너리를 비교해 무엇이 고쳐졌는지(어떤 버그였는지) 찾아내는 분석 방법."
related: ["[[Symbols]]", "[[CLFS]]", "[[LPE]]"]
status: draft
---

## 어떻게 쓰이나

- 순서: 업데이트 전·후 파일 확보 → 심볼 받기([[Symbols]]) → 함수 단위 비교 → 바뀐 함수의 추가된 검사를 보고 원래 버그 추정.
- 도구: BinDiff, Diaphora, Ghidra Version Tracking. 파일 버전 확보에는 Winbindex 같은 색인 사이트가 쓰인다.
- Patch Tuesday 직후 1-day 분석, 패치가 불완전한지(변형 버그) 확인에 쓴다.

## 헷갈리는 점

- 바뀐 함수가 많아서 보안 수정과 일반 수정을 구분하는 것이 일이다. 공개된 CVE 설명의 구성요소 이름으로 범위를 좁힌다.
- 결과를 "확인된 취약점"으로 쓰려면 재현이 필요하다. 비교 결과만으로는 추정(HYPOTHESIS)이다.
