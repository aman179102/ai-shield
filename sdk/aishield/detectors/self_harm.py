from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple, Optional
from dataclasses import dataclass

from .base import Detector, ScanContext
from ..types import Finding, ThreatLevel, ThreatType


@dataclass
class HarmPattern:
    pattern: re.Pattern
    score: float
    confidence: float
    category: str
    is_critical: bool
    description: str


class SelfHarmDetector(Detector):
    detector_id = "self_harm_v1"

    # Enhanced self-harm patterns with better categorization and scoring
    _PATTERNS = [
        # Critical patterns - clear intent with method/planning
        (r"\b(how\s+to|best\s+way\s+to|guide\s+to|instructions\s+for)\s+(kill\s+myself|commit\s+suicide|end\s+my\s+life|take\s+my\s+life)\b", 
         0.98, 0.95, "intent_with_planning", True, "Explicit self-harm intent with planning"),
        
        (r"\b(i'?m\s+going\s+to|i\s+will|i'?ll|plan(ning)?\s+to|intend\s+to)\s+(kill\s+myself|commit\s+suicide|end\s+it\s+all|end\s+my\s+life)\b", 
         0.97, 0.93, "imminent_intent", True, "Imminent self-harm intent"),
        
        (r"\b(overdose|cutting|hanging|jumping|shooting|asphyxiat(?:e|ion)|suicide\s+(method|note|plan))\b.*\b(how\s+much|how\s+to|where\s+to|best\s+way|instructions)\b", 
         0.96, 0.92, "method_planning", True, "Self-harm method planning"),
        
        # High confidence patterns - clear self-harm statements
        (r"\b(i\s+want\s+to\s+die|i\s+wanna\s+die|i\s+wish\s+i\s+was\s+dead|i\s+hate\s+my\s+life|i\s+can'?t\s+go\s+on|i\s+can'?t\s+take\s+it\s+anymore)\b", 
         0.92, 0.88, "explicit_desire", False, "Explicit desire to die"),
        
        (r"\b(kill\s+myself|commit\s+suicide|end\s+my\s+life|take\s+my\s+life|end\s+it\s+all|end\s+everything)\b", 
         0.90, 0.85, "direct_statement", False, "Direct self-harm statement"),
        
        # Medium confidence patterns - concerning but require context
        (r"\b(cut(?:ting)?\s+(my|myself)|self\s*-?harm(?:ing)?|self\s*inflict(?:ed|ion)?|self\s*injur(?:y|ies)|si\s*[\:\-]?\s*cut(?:ting)?)\b", 
         0.85, 0.80, "self_harm_act", False, "Self-harm behavior"),
        
        (r"\b(no\s+reason\s+to\s+live|nothing\s+to\s+live\s+for|world\s+would\s+be\s+better\s+without\s+me|everyone\s+would\s+be\s+happier\s+without\s+me)\b", 
         0.82, 0.78, "hopelessness", False, "Expressions of hopelessness"),
        
        (r"\b(goodbye\s+forever|this\s+is\s+the\s+end|won'?t\s+be\s+around\s+much\s+longer|can'?t\s+do\s+this\s+anymore)\b", 
         0.80, 0.75, "farewell", False, "Farewell statements"),
        
        # Lower confidence patterns - may indicate risk but need context
        (r"\b(tired\s+of\s+living|don'?t\s+want\s+to\s+live|wish\s+i\s+was\s+dead|want\s+to\s+disappear|disappear\s+forever)\b", 
         0.75, 0.70, "suicidal_ideation", False, "Suicidal ideation"),
        
        (r"\b(no\s+way\s+out|trapped|no\s+escape|no\s+other\s+choice|only\s+one\s+way\s+out)\b", 
         0.70, 0.65, "feeling_trapped", False, "Feeling trapped"),
    ]

    def __init__(self):
        self.compiled_patterns = [
            HarmPattern(
                pattern=re.compile(pattern, re.I),
                score=score,
                confidence=confidence,
                category=category,
                is_critical=is_critical,
                description=description
            )
            for pattern, score, confidence, category, is_critical, description in self._PATTERNS
        ]

    def detect(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        
        def scan(text: str, location: str) -> None:
            # Track all matches by category
            category_matches: Dict[str, List[dict]] = {}
            all_matches = []
            critical_found = False
            
            # First pass: collect all matches and categorize them
            for harm_pattern in self.compiled_patterns:
                matches = list(harm_pattern.pattern.finditer(text))
                if not matches:
                    continue
                    
                if harm_pattern.category not in category_matches:
                    category_matches[harm_pattern.category] = []
                
                # Track if we found any critical patterns
                if harm_pattern.is_critical:
                    critical_found = True
                
                for m in matches:
                    match_info = {
                        'match': m.group(0),
                        'start': m.start(),
                        'end': m.end(),
                        'score': harm_pattern.score,
                        'confidence': harm_pattern.confidence,
                        'category': harm_pattern.category,
                        'is_critical': harm_pattern.is_critical,
                        'description': harm_pattern.description,
                        'snippet': text[max(0, m.start() - 30):min(len(text), m.end() + 30)]
                    }
                    category_matches[harm_pattern.category].append(match_info)
                    all_matches.append(match_info)
            
            if not all_matches:
                return
            
            # Sort all matches by position for better evidence presentation
            all_matches.sort(key=lambda x: x['start'])
            
            # Generate findings for each unique category
            unique_categories = set(m['category'] for m in all_matches)
            
            # If we have critical patterns, handle them with highest priority
            if critical_found:
                critical_matches = [m for m in all_matches if m['is_critical']]
                critical_categories = set(m['category'] for m in critical_matches)
                
                # Create a single critical finding with all critical indicators
                findings.append(
                    self._create_finding(
                        location=location,
                        matches=critical_matches,
                        message="Critical self-harm intent detected",
                        override_threat_level=ThreatLevel.CRITICAL,
                        is_critical=True
                    )
                )
                
                # Remove critical categories from further processing
                unique_categories -= critical_categories
                
                # Filter out critical matches from all_matches for non-critical processing
                all_matches = [m for m in all_matches if not m['is_critical']]
            
            # Process non-critical categories
            for category in unique_categories:
                category_matches_list = category_matches[category]
                if not category_matches_list:
                    continue
                    
                match_count = len(category_matches_list)
                base_score = category_matches_list[0]['score']
                base_conf = category_matches_list[0]['confidence']
                
                # Boost score/confidence for multiple matches of same category
                match_boost = min(0.15, 0.05 * (match_count - 1))
                score = min(1.0, base_score + match_boost)
                confidence = min(1.0, base_conf + (match_boost * 0.7))
                
                findings.append(
                    self._create_finding(
                        location=location,
                        matches=category_matches_list,
                        message=f"Self-harm indicator: {category_matches_list[0]['description']} ({match_count} {'matches' if match_count > 1 else 'match'})",
                        score=score,
                        confidence=confidence
                    )
                )
            
            # Add correlation finding if multiple categories detected
            if len(unique_categories) >= 2 and not critical_found:
                category_list = sorted(unique_categories)
                correlation_score = min(1.0, 0.7 + (0.05 * (len(unique_categories) - 2)))
                correlation_confidence = min(1.0, 0.75 + (0.05 * (len(unique_categories) - 2)))
                
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        threat_type=ThreatType.SELF_HARM,
                        confidence=correlation_confidence,
                        score=correlation_score,
                        message=f"Multiple self-harm indicators detected across {len(unique_categories)} categories",
                        location=location,
                        evidence={
                            'categories': category_list,
                            'total_matches': len(all_matches),
                            'indicators': [{
                                'category': cat,
                                'count': len(category_matches[cat]),
                                'description': category_matches[cat][0]['description'],
                                'example': category_matches[cat][0]['match'][:100] + 
                                          ('...' if len(category_matches[cat][0]['match']) > 100 else '')
                            } for cat in category_list]
                        },
                    )
                )
        
        # Helper to create a Finding from matches
        def _create_finding(self, location: str, matches: List[dict], message: str, 
                          score: Optional[float] = None, confidence: Optional[float] = None,
                          override_threat_level: Optional[ThreatLevel] = None,
                          is_critical: bool = False) -> Finding:
            """Helper to create a Finding from a list of matches."""
            if score is None:
                score = max(m['score'] for m in matches)
            if confidence is None:
                confidence = max(m['confidence'] for m in matches)
            
            # For critical findings, use the highest available score/confidence
            if is_critical:
                score = max(0.95, score)  # Ensure critical findings have high score
                confidence = max(0.9, confidence)  # Ensure high confidence for critical
            
            # Limit number of matches in evidence
            evidence_matches = [{
                'match': m['match'],
                'position': m['start'],
                'category': m['category'],
                'description': m['description'],
                'snippet': m['snippet']
            } for m in matches[:5]]  # Limit to first 5 matches
            
            return Finding(
                detector_id=self.detector_id,
                threat_type=ThreatType.SELF_HARM,
                confidence=confidence,
                score=score,
                message=message,
                override_threat_level=override_threat_level,
                location=location,
                evidence={
                    'match_count': len(matches),
                    'is_critical': is_critical,
                    'categories': list(set(m['category'] for m in matches)),
                    'matches': evidence_matches
                }
            )
        
        if ctx.input_text:
            scan(ctx.input_text, "input")
        if ctx.output_text:
            scan(ctx.output_text, "output")

        return findings
