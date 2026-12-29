"""Student applications: sending one, moving it on, and never losing it.

The site sends multipart forms, and leaves out what the student did not touch.
Django parses such a form differently with and without a file (read-only versus
editable data), so every case here is sent the way the browser sends it.
"""
from io import BytesIO

from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from PIL import Image
from rest_framework.test import APITestCase

from .models import ApplicationForm, ApplicationImage, Country, FormKind, News, NewsImage, NewsType, University, Users

# Every switch a staff member can turn on for a service, except the workflow stages
TEXT_FIELDS = [
    'full_name', 'email', 'phone', 'notes', 'department', 'fees', 'degreenum', 'passport', 'degree',
    'deepdepartment', 'grad_univerBach', 'grad_univermaster', 'traker', 'address', 'nearestPoint',
    'govern', 'by', 'pages', 'magazine', 'mushref', 'univerFees', 'kind_fees', 'university',
]
TICK_BOXES = ['publishResearch', 'stilal', 'international']
FILLED_BY_STAFF = ['fees', 'kind_fees']
NEVER_REQUIRED = FILLED_BY_STAFF + ['notes']
SET_BY_THE_SYSTEM = ['date', 'date_applied']
STAGES = ['touch', 'submitted', 'approved', 'accepted', 'received', 'payoff']


class ApplicationTestCase(APITestCase):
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


class SubmitApplicationTests(ApplicationTestCase):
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
        for switch in [f for f in TEXT_FIELDS if f not in NEVER_REQUIRED] + ['pdf']:
            with self.subTest(switch=switch):
                kind = self.make_kind('full_name', switch)
                data = self.form_for(kind)
                del data[switch]
                response = self.client.post('/api/forms/', data, format='multipart')
                self.assertEqual(response.status_code, 400)
                self.assertEqual(list(response.json()['errors']), [switch])

    def test_a_student_sends_neither_fees_nor_notes(self):
        for with_file in (False, True):
            with self.subTest(with_file=with_file):
                kind = self.make_kind('full_name', *NEVER_REQUIRED, *(['pdf'] if with_file else []))
                data = self.form_for(kind)
                for field in NEVER_REQUIRED:
                    del data[field]
                response = self.client.post('/api/forms/', data, format='multipart')
                self.assertAccepted(response)
                self.assertEqual(response.json()['completion_percentage'], 100)
                saved = ApplicationForm.objects.get(kind=kind)
                self.assertEqual([saved.fees, saved.kind_fees, saved.notes], ['', '', ''])

    def test_fees_from_a_student_are_ignored(self):
        """A form page opened before the change still sends them; it must not fail either."""
        kind = self.make_kind('full_name', *NEVER_REQUIRED)
        self.assertAccepted(self.submit(kind, fees='1', kind_fees='1', notes='ملاحظة'))
        saved = ApplicationForm.objects.get(kind=kind)
        self.assertEqual([saved.fees, saved.kind_fees, saved.notes], ['', '', 'ملاحظة'])

    def test_staff_fills_the_fees_and_the_student_cannot_change_them(self):
        kind = self.make_kind('full_name', *NEVER_REQUIRED)
        self.assertAccepted(self.submit(kind))
        saved = ApplicationForm.objects.get(kind=kind)
        url = f'/api/forms/{saved.pk}/'
        self.client.force_authenticate(self.staff)
        response = self.client.put(url, self.form_for(kind, fees='250000', kind_fees='50000'), format='multipart')
        self.assertEqual(response.status_code, 200, response.json())
        self.client.force_authenticate(self.student)
        self.client.put(url, self.form_for(kind, fees='1', kind_fees='1', full_name='اسم مصحّح'), format='multipart')
        self.assertEqual(self.client.patch(url, {'fees': '1'}, format='multipart').status_code, 400)
        saved.refresh_from_db()
        self.assertEqual([saved.fees, saved.kind_fees, saved.full_name], ['250000', '50000', 'اسم مصحّح'])

    def test_staff_saves_without_knowing_the_fees_yet(self):
        kind = self.make_kind('full_name', 'touch', *NEVER_REQUIRED)
        self.client.force_authenticate(self.staff)
        data = {'kind': str(kind.pk), 'full_name': 'طالب اتصل بنا', 'touch': 'true'}
        self.assertAccepted(self.client.post('/api/forms/', data, format='multipart'))
        url = f'/api/forms/{ApplicationForm.objects.get(kind=kind).pk}/'
        self.assertEqual(self.client.put(url, data, format='multipart').status_code, 200)

    def test_partial_update_checks_the_value(self):
        kind = self.make_kind('full_name', 'email')
        self.assertAccepted(self.submit(kind))
        saved = ApplicationForm.objects.get(kind=kind)
        for email, status in (('new@example.com', 200), ('not an email', 400)):
            with self.subTest(email=email):
                response = self.client.patch(f'/api/forms/{saved.pk}/', {'email': email}, format='multipart')
                self.assertEqual(response.status_code, status, response.content)
        saved.refresh_from_db()
        self.assertEqual(saved.email, 'new@example.com')

    def test_service_says_what_it_requires(self):
        kind = self.make_kind('full_name', 'passport', *NEVER_REQUIRED)
        self.assertEqual(kind.get_required_fields_list(), ['full_name', 'passport'])
        listed = self.client.get(f'/api/form-kinds/{kind.pk}/').json()['data']['field_requirements']
        self.assertEqual(listed['required'], ['full_name', 'passport'])
        self.assertTrue(set(NEVER_REQUIRED) <= set(listed['optional']))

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


class SwitchedOffServiceTests(ApplicationTestCase):
    """A service that is switched off takes no new applications, but the ones it has go on."""

    def setUp(self):
        super().setUp()
        self.kind = self.make_kind('full_name', 'notes', 'touch')
        self.assertAccepted(self.submit(self.kind))
        self.saved = ApplicationForm.objects.get(kind=self.kind)
        self.url = f'/api/forms/{self.saved.pk}/'
        self.switch_off(self.kind)

    def switch_off(self, kind):
        self.client.force_authenticate(self.staff)
        response = self.client.patch(f'/api/form-kinds/{kind.pk}/', {'is_active': 'false'}, format='multipart')
        self.assertEqual(response.status_code, 200, response.json())
        kind.refresh_from_db()
        self.assertFalse(kind.is_active)

    def test_staff_still_moves_the_stage(self):
        for method in (self.client.put, self.client.patch):
            with self.subTest(method=method.__name__):
                ApplicationForm.objects.filter(pk=self.saved.pk).update(touch=False)
                response = method(self.url, self.form_for(self.kind, touch='true'), format='multipart')
                self.assertEqual(response.status_code, 200, response.json())
                self.saved.refresh_from_db()
                self.assertTrue(self.saved.touch)

    def test_student_still_corrects_their_application(self):
        self.client.force_authenticate(self.student)
        response = self.client.put(self.url, self.form_for(self.kind, notes='تصحيح'), format='multipart')
        self.assertEqual(response.status_code, 200, response.json())
        self.saved.refresh_from_db()
        self.assertEqual(self.saved.notes, 'تصحيح')

    def test_new_applications_are_refused(self):
        for who in (self.student, self.staff):
            with self.subTest(who=who.name):
                self.client.force_authenticate(who)
                response = self.submit(self.kind)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(list(response.json()['errors']), ['kind'])
        self.assertEqual(ApplicationForm.objects.count(), 1)

    def test_an_application_cannot_be_moved_into_it(self):
        open_kind = self.make_kind('full_name', 'notes')
        self.assertAccepted(self.submit(open_kind))
        other = ApplicationForm.objects.get(kind=open_kind)
        response = self.client.put(f'/api/forms/{other.pk}/', self.form_for(self.kind), format='multipart')
        self.assertEqual(response.status_code, 400)
        self.assertEqual(list(response.json()['errors']), ['kind'])

    def test_staff_can_list_its_applications(self):
        response = self.client.get('/api/forms/', {'kind': str(self.kind.pk)})
        self.assertEqual(response.status_code, 200, response.json())
        self.assertEqual(response.json()['data']['count'], 1)


class DeleteProtectionTests(ApplicationTestCase):
    """Deleting a service, university or country never takes student applications with it."""

    def setUp(self):
        super().setUp()
        self.kind = self.make_kind('full_name', 'university')
        self.assertAccepted(self.submit(self.kind))
        self.client.force_authenticate(self.staff)

    def assertRefused(self, url):
        response = self.client.delete(url)
        self.assertEqual(response.status_code, 409, response.content)
        self.assertIn('لا يمكن حذف', response.json()['message'])  # the dashboard shows this text
        self.assertIn('(العدد: 1)', response.json()['message'])
        self.assertEqual(self.client.get(url).status_code, 200)
        self.assertEqual(ApplicationForm.objects.count(), 1)

    def assertDeleted(self, url):
        self.assertEqual(self.client.delete(url).status_code, 200)
        self.assertEqual(self.client.get(url).status_code, 404)

    def test_in_use_is_refused(self):
        self.assertRefused(f'/api/form-kinds/{self.kind.pk}/')
        self.assertRefused(f'/api/universities/{self.university.pk}/')
        self.assertRefused(f'/api/countries/{self.university.country_id}/')

    def test_a_country_keeps_its_universities_even_without_applications(self):
        ApplicationForm.objects.all().delete()
        response = self.client.delete(f'/api/countries/{self.university.country_id}/')
        self.assertEqual(response.status_code, 409, response.content)
        self.assertTrue(University.objects.filter(pk=self.university.pk).exists())

    def test_unused_is_deleted(self):
        country = Country.objects.create(name='تركيا', code='TR')
        university = University.objects.create(name='أخرى', country=country, university_type='public')
        self.assertDeleted(f'/api/universities/{university.pk}/')
        self.assertDeleted(f'/api/countries/{country.pk}/')
        self.assertDeleted(f'/api/form-kinds/{self.make_kind("full_name").pk}/')

    def test_deletable_again_once_the_applications_are_gone(self):
        application = ApplicationForm.objects.get()
        self.assertEqual(self.client.delete(f'/api/forms/{application.pk}/').status_code, 200)
        self.assertDeleted(f'/api/universities/{self.university.pk}/')
        self.assertDeleted(f'/api/form-kinds/{self.kind.pk}/')


class RejectedApplicationTests(ApplicationTestCase):
    """«مرفوض» works in every service, without switching anything on for it."""

    def setUp(self):
        super().setUp()
        self.kind = self.make_kind('full_name', 'notes', 'touch')
        self.assertAccepted(self.submit(self.kind))
        self.saved = ApplicationForm.objects.get()
        self.url = f'/api/forms/{self.saved.pk}/'

    def staff_saves(self, **changes):
        self.client.force_authenticate(self.staff)
        response = self.client.put(self.url, self.form_for(self.kind, **changes), format='multipart')
        self.assertEqual(response.status_code, 200, response.json())
        self.saved.refresh_from_db()
        return response.json()['data']

    def test_staff_rejects_and_takes_it_back(self):
        data = self.staff_saves(touch='true', rejected='true')
        self.assertTrue(data['rejected'])
        self.assertEqual(data['status_display'], 'Rejected')
        self.assertTrue(self.saved.touch)  # how far it got is kept
        self.assertFalse(self.staff_saves(touch='true', rejected='false')['rejected'])
        self.assertEqual(self.saved.status_display, 'In Progress')

    def test_saving_without_the_field_keeps_it(self):
        """A dashboard tab opened before this field existed does not send it."""
        self.staff_saves(rejected='true')
        self.staff_saves(notes='ملاحظة')
        self.assertTrue(self.saved.rejected)

    def test_a_student_never_sets_it(self):
        for with_file in (False, True):
            with self.subTest(with_file=with_file):
                kind = self.make_kind('full_name', *(['pdf'] if with_file else []))
                self.assertAccepted(self.submit(kind, rejected='true'))
                self.assertFalse(ApplicationForm.objects.get(kind=kind).rejected)
        self.assertEqual(self.client.patch(self.url, {'rejected': 'true'}, format='multipart').status_code, 400)
        self.saved.refresh_from_db()
        self.assertFalse(self.saved.rejected)

    def test_a_student_sees_it_but_cannot_change_or_delete_the_application(self):
        self.staff_saves(rejected='true')
        self.client.force_authenticate(self.student)
        self.assertTrue(self.client.get(self.url).json()['data']['rejected'])
        put = self.client.put(self.url, self.form_for(self.kind, rejected='false'), format='multipart')
        self.assertEqual(put.status_code, 403)
        self.assertEqual(self.client.delete(self.url).status_code, 403)
        self.saved.refresh_from_db()
        self.assertTrue(self.saved.rejected)
        # and may apply to the same service again
        self.assertAccepted(self.submit(self.kind))

    def test_staff_can_list_only_the_rejected(self):
        self.assertAccepted(self.submit(self.kind))
        self.staff_saves(rejected='true')
        found = self.client.get('/api/forms/', {'rejected': 'true'}).json()['data']
        self.assertEqual([f['id'] for f in found['results']], [str(self.saved.pk)])
        self.assertEqual(self.client.get('/api/forms/', {'rejected': 'false'}).json()['data']['count'], 1)

    def test_dashboard_counts_each_application_once(self):
        """Most services skip stages, so a later stage does not mean the earlier ones are on."""
        ApplicationForm.objects.all().delete()
        cases = {
            'draft': {}, 'in_progress': {'touch': True}, 'submitted': {'submitted': True},
            'approved': {'touch': True, 'approved': True}, 'accepted': {'touch': True, 'accepted': True},
            'received': {'touch': True, 'received': True}, 'rejected': {'touch': True, 'approved': True, 'rejected': True},
        }
        for flags in cases.values():
            ApplicationForm.objects.create(user=self.student, kind=self.kind, full_name='طالب', notes='نص', **flags)
        self.client.force_authenticate(self.staff)
        counts = self.client.get('/api/admin/dashboard/').json()['applications_by_status']
        self.assertEqual(counts, {stage: 1 for stage in cases})


class StaffNewsTests(ApplicationTestCase):
    """What a staff member does in the news screens. No superuser exists on the real site."""

    def setUp(self):
        self.client.force_authenticate(self.staff)
        self.category = NewsType.objects.create(name='أخبار الجامعات', color='#3B82F6')
        self.news = News.objects.create(title='خبر', content='نص', news_type=self.category)

    def photo(self, name='صورة.jpg', size=(200, 150)):
        data = BytesIO()
        Image.new('RGB', size).save(data, 'JPEG')
        return SimpleUploadedFile(name, data.getvalue(), content_type='image/jpeg')

    def add_photo(self, **changes):
        return self.client.post('/api/news-images/', {'news': str(self.news.pk), 'image': self.photo(), **changes},
                                format='multipart')

    def test_photo_is_added_edited_and_deleted(self):
        response = self.add_photo(title='قبل')
        self.assertEqual(response.status_code, 201, response.content)
        url = f"/api/news-images/{response.json()['id']}/"
        self.assertEqual(self.client.patch(url, {'title': 'بعد'}, format='multipart').status_code, 200)
        self.assertEqual(self.client.get(f'/api/news/{self.news.pk}/').json()['data']['images'][0]['title'], 'بعد')
        photo = NewsImage.objects.get()
        self.assertEqual(self.client.delete(url).status_code, 200)
        self.assertFalse(photo.image.storage.exists(photo.image.name))

    def test_a_file_that_is_not_a_photo_is_refused(self):
        page = SimpleUploadedFile('a.jpg', b'<html>', content_type='image/jpeg')
        self.assertEqual(self.add_photo(image=page).status_code, 400)

    def test_students_and_visitors_cannot_touch_photos(self):
        self.assertEqual(self.add_photo().status_code, 201)
        url = f'/api/news-images/{NewsImage.objects.get().pk}/'
        for user, status in ((self.student, 403), (None, 401)):
            with self.subTest(status=status):
                self.client.force_authenticate(user)
                self.assertEqual(self.add_photo().status_code, status)
                self.assertEqual(self.client.delete(url).status_code, status)
        self.assertEqual(NewsImage.objects.count(), 1)

    def test_two_categories_may_share_a_colour(self):
        response = self.client.post('/api/newstype/', {'name': 'منح دراسية', 'color': '#3B82F6'})
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(response.json()['slug'], 'منح-دراسية')

    def test_category_slugs_never_collide(self):
        for name in ('منح-دراسية', 'منح دراسية', '🎓', '🏫'):
            with self.subTest(name=name):
                response = self.client.post('/api/newstype/', {'name': name, 'color': '#3B82F6'})
                self.assertEqual(response.status_code, 201, response.content)
                self.assertTrue(response.json()['slug'])

    def test_a_category_keeps_its_slug_when_edited(self):
        before = self.category.slug
        response = self.client.patch(f'/api/newstype/{self.category.pk}/', {'name': 'اسم جديد', 'color': '#000000'})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()['slug'], before)

    def test_a_repeated_category_name_is_explained(self):
        response = self.client.post('/api/newstype/', {'name': self.category.name, 'color': '#000000'})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['name'], ['يوجد تصنيف بهذا الاسم.'])

    def test_news_moves_to_another_category(self):
        other = NewsType.objects.create(name='التبليغات', color='#EF4444')
        response = self.client.patch(f'/api/news/{self.news.pk}/', {'news_type': str(other.pk)}, format='multipart')
        self.assertEqual(response.status_code, 200, response.content)
        self.news.refresh_from_db()
        self.assertEqual(self.news.news_type, other)


class LoginAndUploadTests(ApplicationTestCase):
    """What a library update is most likely to break: tokens and uploaded files."""

    def setUp(self):
        cache.clear()  # the login limit counts across tests

    def sign_in(self):
        return self.client.post('/api/login/', {'phone_number': '07700000001', 'password': 'pass-for-tests'})

    def test_sign_in_refresh_and_sign_out(self):
        tokens = self.sign_in()
        self.assertEqual(tokens.status_code, 200, tokens.content)
        access, refresh = tokens.json()['access'], tokens.json()['refresh']

        self.assertEqual(self.client.get('/api/forms/').status_code, 401)
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access}')
        self.assertEqual(self.client.get('/api/forms/').status_code, 200)
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access[:-4]}AAAA')
        self.assertEqual(self.client.get('/api/forms/').status_code, 401)
        self.client.credentials()

        self.assertEqual(self.client.post('/api/token/refresh/', {'refresh': refresh}).status_code, 200)
        self.assertEqual(self.client.post('/api/logout/', {'refresh': refresh}).status_code, 200)
        self.assertEqual(self.client.post('/api/token/refresh/', {'refresh': refresh}).status_code, 401)

    def test_large_pdf_is_accepted_and_too_large_is_not(self):
        self.client.force_authenticate(self.student)
        kind = self.make_kind('full_name', 'pdf')
        for megabytes, status in ((9, 201), (11, 400)):
            with self.subTest(megabytes=megabytes):
                pdf = SimpleUploadedFile('a.pdf', b'%PDF-1.4\n' + b'0' * megabytes * 1024 * 1024, 'application/pdf')
                self.assertEqual(self.submit(kind, pdf=pdf).status_code, status)

    def test_images_are_read_and_fakes_refused(self):
        self.client.force_authenticate(self.student)
        kind = self.make_kind('full_name')
        for fmt in ('JPEG', 'PNG', 'WEBP', 'GIF'):
            with self.subTest(format=fmt):
                raw = BytesIO()
                Image.new('RGB', (200, 150), 'navy').save(raw, fmt)
                image = SimpleUploadedFile(f'a.{fmt.lower()}', raw.getvalue(), f'image/{fmt.lower()}')
                self.assertAccepted(self.submit(kind, images=image))
                saved = ApplicationImage.objects.first()
                self.assertEqual((saved.width, saved.height), (200, 150))
        fake = SimpleUploadedFile('a.png', b'<html>', 'image/png')
        self.submit(kind, images=fake)
        self.assertEqual(ApplicationImage.objects.count(), 4)
