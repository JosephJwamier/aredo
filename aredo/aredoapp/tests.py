"""Submitting applications, for every combination a service can switch on.

The site sends multipart forms, and leaves out what the student did not touch.
Django parses such a form differently with and without a file (read-only versus
editable data), so every case here is sent the way the browser sends it.
"""
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.test import APITestCase

from .models import ApplicationForm, Country, FormKind, University, Users

# Every switch a staff member can turn on for a service, except the workflow stages
TEXT_FIELDS = [
    'full_name', 'email', 'phone', 'notes', 'department', 'fees', 'degreenum', 'passport', 'degree',
    'deepdepartment', 'grad_univerBach', 'grad_univermaster', 'traker', 'address', 'nearestPoint',
    'govern', 'by', 'pages', 'magazine', 'mushref', 'univerFees', 'kind_fees', 'university',
]
TICK_BOXES = ['publishResearch', 'stilal', 'international']
SET_BY_THE_SYSTEM = ['date', 'date_applied']
STAGES = ['touch', 'submitted', 'approved', 'accepted', 'received', 'payoff']


class SubmitApplicationTests(APITestCase):
    @classmethod
    def setUpTestData(cls):
        cls.student = Users.objects.create_user(phone_number='07700000001', name='طالب', password='pass-for-tests')
        cls.staff = Users.objects.create_user(phone_number='07700000002', name='موظف', password='pass-for-tests')
        Users.objects.filter(pk=cls.staff.pk).update(is_staff=True)
        cls.staff.refresh_from_db()
        country = Country.objects.create(name='ايران', code='IR')
        cls.university = University.objects.create(name='جامعة', country=country, university_type='public')

    def setUp(self):
        self.client.force_authenticate(self.student)

    def make_kind(self, *switches):
        return FormKind.objects.create(
            name=f'خدمة {FormKind.objects.count() + 1}', manager='فريق', **{s: True for s in switches}
        )

    def form_for(self, kind, **changes):
        """What the site sends: the visible fields only, tick boxes only when ticked."""
        special = {'email': 'a@example.com', 'phone': '07701234567', 'degree': 'master', 'govern': 'baghdad',
                   'by': 'baghdad', 'university': str(self.university.pk)}
        data = {f: special.get(f, 'نص') for f in TEXT_FIELDS if getattr(kind, f)}
        data.update({s: 'false' for s in STAGES if getattr(kind, s)})
        if kind.pdf:
            data['pdf'] = SimpleUploadedFile('a.pdf', b'%PDF-1.4\n%%EOF', content_type='application/pdf')
        return {'kind': str(kind.pk), **data, **changes}

    def submit(self, kind, **changes):
        return self.client.post('/api/forms/', self.form_for(kind, **changes), format='multipart')

    def assertAccepted(self, response):
        self.assertEqual(response.status_code, 201, response.json())

    def test_each_switch_alone(self):
        for switch in TEXT_FIELDS + TICK_BOXES + SET_BY_THE_SYSTEM + STAGES + ['pdf']:
            with self.subTest(switch=switch):
                self.assertAccepted(self.submit(self.make_kind(switch)))

    def test_everything_on_without_and_with_a_file(self):
        everything = TEXT_FIELDS + TICK_BOXES + SET_BY_THE_SYSTEM + STAGES
        self.assertAccepted(self.submit(self.make_kind(*everything)))
        self.assertAccepted(self.submit(self.make_kind(*everything, 'pdf')))

    def test_every_governorate(self):
        kind = self.make_kind('govern')
        for value, _ in ApplicationForm.GOVERNORATE_CHOICES:
            with self.subTest(governorate=value):
                self.assertAccepted(self.submit(kind, govern=value))

    def test_a_missing_field_is_named(self):
        for switch in TEXT_FIELDS + ['pdf']:
            with self.subTest(switch=switch):
                kind = self.make_kind('full_name', switch)
                data = self.form_for(kind)
                del data[switch]
                response = self.client.post('/api/forms/', data, format='multipart')
                self.assertEqual(response.status_code, 400)
                self.assertEqual(list(response.json()['errors']), [switch])

    def test_ticked_box_is_saved(self):
        kind = self.make_kind('stilal')
        self.assertAccepted(self.submit(kind, stilal='true'))
        self.assertTrue(ApplicationForm.objects.get(kind=kind).stilal)

    def test_student_cannot_set_the_stage(self):
        for with_file in (False, True):
            with self.subTest(with_file=with_file):
                kind = self.make_kind(*STAGES, *(['pdf'] if with_file else []))
                self.assertAccepted(self.submit(kind, **{s: 'true' for s in STAGES}))
                saved = ApplicationForm.objects.get(kind=kind)
                self.assertEqual([s for s in STAGES if getattr(saved, s)], [])

    def test_staff_moves_the_stage(self):
        kind = self.make_kind('full_name', 'touch', 'date', 'stilal')
        self.assertAccepted(self.submit(kind))
        saved = ApplicationForm.objects.get(kind=kind)
        self.client.force_authenticate(self.staff)
        response = self.client.put(f'/api/forms/{saved.pk}/', self.form_for(kind, touch='true'), format='multipart')
        self.assertEqual(response.status_code, 200, response.json())
        saved.refresh_from_db()
        self.assertTrue(saved.touch)
