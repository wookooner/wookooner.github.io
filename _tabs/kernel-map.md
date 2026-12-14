---
# 커널 맵 탭. 뷰어 본체는 /kernel-map/view/ (kernel-map.html), 데이터는 _glossary/ + _data/kernel_map.yml.
title: 커널 맵
icon: fas fa-project-diagram
order: 6
---

용어집 노트를 **유저 모드 / 커널 모드 그래프**와 **커널 가상 주소 공간 메모리 맵**으로 보는 뷰어입니다.

<p>
<a class="btn btn-primary" href="{{ '/kernel-map/view/' | relative_url }}">커널 맵 열기 →</a>
<a class="btn btn-outline-primary" href="{{ '/kernel-map/standalone.html' | relative_url }}">단일 파일(오프라인) ↗</a>
</p>

> **단일 파일(오프라인)** 은 뷰어 전체(d3 · 로직 · 데이터)를 한 HTML에 담은 자립형 버전입니다. 내려받아 인터넷 없이 브라우저로 열거나 그대로 공유할 수 있습니다(최신 Chrome · Edge · Firefox · Safari). 배포할 때마다 최신 데이터로 다시 생성됩니다.
{: .prompt-info }

- **표 형태**입니다. 행(세로)은 처리 단계·링(유저 → syscall 경계 → 객체·보안 → I/O → 드라이버 → 메모리 → 레지스트리 …), 열(가로)은 **선언 출처**(맨 왼쪽이 비공개 내부, 이어서 Native API · WDK 공개 · SDK 공개 · 기타)입니다. 모듈·드라이버는 레인 머리에 버블, 함수·구조체·타입·상수는 해당 단계×출처 셀에 모입니다. 레인 제목을 클릭하면 서브시스템 아키텍처·취약점 통계가, `.sys` 드라이버를 클릭하면 5단 인스펙터(식별·공격 표면·함수·풀·CVE)가 오른쪽에 열립니다. 레인 경계를 끌어 높이를 조절하고, 툴바 *범례*에서 출처·타입별로 켜고 끕니다.
- 검색창에 함수·구조체·드라이버 이름을 넣으면 그 노드와 이웃이 펼쳐지고, 정의·본문·연결이 오른쪽에 뜹니다.
- 노드에 마우스를 올리면 직접 연결된 노드와 관계 라벨만 강조되고, 그 데이터가 놓이는 메모리 영역이 빛납니다.
- 메모리 블록을 누르면 그 메모리를 쓰는 노드만 강조됩니다.
- 시나리오: `DeviceIoControl → afd.sys`, `RegOpenKeyExW → 하이브 셀`, 드라이버 로드, 인터럽트 → DPC를 단계별로 재생합니다.

## 내용 추가하기

- 새 용어: `_glossary/`에 노트를 만들면 다음 빌드에서 그래프에 자동으로 들어갑니다. 위치는 이름 접두사·폴더·`defined_in`으로 자동 분류됩니다.
- 위치를 직접 정하려면 노트 frontmatter에 적습니다.

```yaml
ring: kernel                 # user | kernel
module: "[[afd.sys]]"        # 이 노드가 모일 모듈·구성요소
memory: [nonpaged]           # user | nonpaged | paged | registry | ptes | session | images
edges: ["호출 [[AfdDispatch]]", "할당 [[IRP]]"]   # 라벨 + 대상, 화살표 방향은 이 노트 → 대상
decl: wdm                    # 선언 출처(표의 열). 보통은 defined_in에 헤더 이름을 적으면 자동
```

- 흐름 화살표·메모리 슬롯·시나리오는 `_data/kernel_map.yml`에서 고칩니다.
- 뷰어 안의 `＋ 노드·연결 추가`는 브라우저에만 저장됩니다. 노드 상세의 **노트로 복사**로 노트 형식을 받아 `_glossary/`에 넣으면 영구 반영됩니다.
