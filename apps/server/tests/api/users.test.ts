import request, { SuperTest, Test } from 'supertest';
import Database from 'better-sqlite3';
import { createApp } from '../../src/app.js';
import { Role } from '@OpsiMate/shared';

describe("Users API By Id", () => {
  let app: SuperTest<Test>;
  let db: Database.Database;
  let adminToken: string;

  beforeAll(async () => {
    db = new Database(":memory:");
    const expressApp = await createApp(db);
    app = request(expressApp) as unknown as SuperTest<Test>;

    // Register an admin user and get token
    await app.post("/api/v1/users/register").send({
      email: "admin@example.com",
      fullName: "Admin User",
      password: "securepassword",
    });

    const loginRes = await app.post("/api/v1/users/login").send({
      email: "admin@example.com",
      password: "securepassword",
    });
    adminToken = loginRes.body.token;
  });

  beforeEach(() => {
    // Delete all users except the admin to keep a stable baseline
    db.exec("DELETE FROM users WHERE email != 'admin@example.com'");
  });

  afterAll(() => {
    db.close();
  });

  describe("DELETE /api/v1/users/:id",  () => {
    test("Successfully delete a user with valid ID and admin permissions", async () => {
      const crtRes = await app
        .post("/api/v1/users")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          email: "user@example.com",
          fullName: "User",
          password: "password123",
          role: Role.Viewer,
        });

      expect(crtRes.status).toBe(201);
      const userId: number = crtRes.body.data.id;

      const delRes = await app
        .delete(`/api/v1/users/${userId}`)
        .set("Authorization", `Bearer ${adminToken}`);
      
      expect([200, 204]).toContain(delRes.status);

      if(delRes.status === 200) {
        expect(delRes.body).toEqual(
          expect.objectContaining({success: true})
        );
      }

      const row = db
        .prepare("SELECT id FROM users WHERE id = ?")
        .get(userId) as {id: number} | undefined;

      expect(row).toBeUndefined();

      const delResAgain = await app
        .delete(`/api/v1/users/${userId}`)
        .set("Authorization", `Bearer ${adminToken}`);
      expect(delResAgain.status).toBe(404);
    });

    test("Attempt to delete non-existent user (should return 404)", async () => {
      const nonExistentId = 999999;

      const res = await app
        .delete(`/api/v1/users/${nonExistentId}`)
        .set("Authorization", `Bearer ${adminToken}`);
      
      expect(res.status).toBe(404);
      expect(res.body).toEqual(
        expect.objectContaining({success: false})
      );
    });

    test("Verify correct permissions — only admins can delete users", async () => {
      await app
        .post("/api/v1/users")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          email: "editor@example.com",
          fullName: "Editor",
          password: "password123",
          role: Role.Editor,
        });

      const editorLogin = await app.post("/api/v1/users/login").send({
        email: "editor@example.com",
        password: "password123",
      })

      const editorToken = editorLogin.body.token as string;

      const targetUser = await app
        .post("/api/v1/users")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          email: "target@example.com",
          fullName: "target",
          password: "password123",
          role: Role.Viewer,
        });
      const targetId: number = targetUser.body.data.id;

      const res = await app
        .delete(`/api/v1/users/${targetId}`)
        .set("Authorization", `Bearer ${editorToken}`);
      
      expect(res.status).toBe(403);
      expect(res.body).toEqual(
        expect.objectContaining({success: false})
      );
    });

    test("Validate response structure (status code, confirmation message)", async () => {
      const crtRes = await app
        .post("/api/v1/users")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          email: "user@example.com",
          fullName: "User",
          password: "password123",
          role: Role.Viewer,
        });
      expect(crtRes.status).toBe(201);
      const userId: number = crtRes.body.data.id;

      const noAuth = await app.delete(`/api/v1/users/${userId}`);
      expect(noAuth.status).toBe(401);
      expect(noAuth.body.success).toBe(false);

      const res = await app
        .delete(`/api/v1/users/${userId}`)
        .set("Authorization", `Bearer ${adminToken}`);
      
      expect([200, 204]).toContain(res.status);

      if(res.status === 200) {
        expect(res.body).toEqual(
          expect.objectContaining({success: true})
        );
      }
    });

    test("Invalid ID format returns 400", async () => {
      const res = await app
        .delete("/api/v1/users/NAN")
        .set("Authorization", `Bearer ${adminToken}`);

      expect(res.status).toBe(400);
      expect(res.body).toEqual(
        expect.objectContaining({success: false})
      );
    });

    test("Audit log records the user deletion", async () => {
      const crtRes = await app
        .post("/api/v1/users")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          email: "user@example.com",
          fullName: "User",
          password: "password123",
          role: Role.Viewer,
        });
      expect(crtRes.status).toBe(201);
      const userId: number = crtRes.body.data.id;

      await app
        .delete(`/api/v1/users/${userId}`)
        .set("Authorization", `Bearer ${adminToken}`);

      const auditRes = await app
        .get("/api/v1/audit")
        .set("Authorization", `Bearer ${adminToken}`);
      
      expect(auditRes.status).toBe(200)

      const {logs} = auditRes.body;
      expect(Array.isArray(logs)).toBe(true);

      const found = logs.some((l: any) => 
        l.resourceType === "USER" && l.actionType === "DELETE" && String(l.resourceId) === String(userId)
      )

      expect(found).toBe(true);
    })
  });
});
