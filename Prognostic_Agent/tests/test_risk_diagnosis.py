"""An assessment explains existing numbers and paths without changing them."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from Prognostic_Agent.contracts import canonical_json
from Prognostic_Agent.prognostic_agent import DETERMINISTIC_CAVEATS, build_risk_forecast
from Prognostic_Agent.risk_diagnosis import HEADINGS, build_risk_diagnosis
from Prognostic_Agent.tests import test_forecasting as fixture


class RiskDiagnosisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = fixture.run()

    def describe(self, response=None):
        return build_risk_diagnosis(response or self.baseline, DETERMINISTIC_CAVEATS)

    def test_explains_recorded_components_evidence_and_conditional_path(self):
        response=deepcopy(self.baseline)
        response['risk_score']=72
        response['impact_assessment']['factor_contributions']={'analyst_behavior':42,'technical_impact':30}
        before=canonical_json(response)
        text=self.describe(response)
        for heading in HEADINGS:self.assertIn(heading+': ',text)
        self.assertIn('72/100',text)
        self.assertIn('behavioral assessment contributes 42 points',text)
        self.assertIn('asset impact contributes 30 points',text)
        self.assertIn('42 + 30 = 72',text)
        self.assertIn('not a probability of future compromise',text)
        self.assertIn('Analyst-supplied starting technique',text)
        self.assertIn('already including asset impact once',text)
        self.assertIn('If the activity is malicious',text)
        self.assertIn('not a predicted attack arrival time',text)
        self.assertIn('not compromised',text)
        for caveat in DETERMINISTIC_CAVEATS:self.assertIn(caveat,text)
        self.assertEqual(canonical_json(response),before)

    def test_null_is_unknown_and_zero_remains_a_real_score(self):
        response=deepcopy(self.baseline)
        response['risk_score']=None
        response['impact_assessment']['factor_contributions']['analyst_behavior']=None
        text=self.describe(response)
        self.assertIn('Not scored',text)
        self.assertIn('behavioral assessment contribution is unknown',text)
        self.assertIn('not treated as zero or safe',text)
        response['risk_score']=0
        self.assertIn('0/100',self.describe(response))

    def test_abstention_does_not_narrate_an_unselected_candidate(self):
        response=deepcopy(self.baseline)
        response.update(status='abstained',reason='stale_evidence',reason_detail='Evidence is stale.',predicted_path=None,likelihood=None)
        text=self.describe(response)
        self.assertIn('impact-only assessment',text)
        self.assertIn('No supported progression is selected',text)
        self.assertNotIn('selected hypothesis is',text)
        self.assertIn('Evidence is stale.',text)
        response['risk_score']=None
        self.assertIn('No combined risk score is available',self.describe(response))

    def test_partial_and_rejected_guards_are_explained_without_assuming_safety(self):
        response=deepcopy(self.baseline)
        response.update(status='partial',reason_detail='A provider timed out.')
        response['issues']=[{'code':'asset_lookup_timeout','detail':'Untrusted detail is not copied'}]
        response['diagnostics']['rejected_transitions']=[{'reasons':['reachability_unresolved']}]
        response['blast_radius'].update(potential_count=0,unknown_relationship_entities=['host:synthetic'])
        text=self.describe(response)
        self.assertIn('Assessment status: partial',text)
        self.assertIn('A provider timed out.',text)
        self.assertIn('reachability_unresolved',text)
        self.assertIn('empty potential list does not establish containment',text)
        self.assertNotIn('Untrusted detail',text)

    def test_report_does_not_copy_identifiers_messages_or_command_lines(self):
        response=deepcopy(self.baseline)
        response['asset_context']['entities'][0]['asset_owner']='private-owner-marker'
        response['evidence_references'][0]['event_id']='private-event-marker'
        text=self.describe(response)
        self.assertNotIn('private-owner-marker',text)
        self.assertNotIn('private-event-marker',text)
        self.assertNotIn('powershell.exe -',text)

    def test_only_explanation_differs_at_the_workflow_boundary(self):
        with patch('Prognostic_Agent.prognostic_agent.enrich_asset_context',return_value=deepcopy(self.baseline['asset_context'])), \
             patch('Prognostic_Agent.prognostic_agent.perf_counter',return_value=1.0):
            with patch('Prognostic_Agent.prognostic_agent.build_risk_diagnosis',return_value='Legacy explanation'):
                before=build_risk_forecast(fixture.alert(),forecast_as_of=fixture.AS_OF)
            after=build_risk_forecast(fixture.alert(),forecast_as_of=fixture.AS_OF)
        excluded={'explanation','generated_at'}
        self.assertEqual(canonical_json({k:v for k,v in before.items() if k not in excluded}),
                         canonical_json({k:v for k,v in after.items() if k not in excluded}))
        self.assertTrue(after['explanation']['summary'].startswith('Assessment: '))
        self.assertIsNone(after['likelihood']['probability'])
