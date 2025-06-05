import { Request, Response } from "express";
import User from "../../../database/models/userModel";
import bcrypt from "bcrypt";

class AuthController {
    // This method register the user
    static async registerUser(req: Request, res: Response) {
        const { username, password, email } = req.body;
        if (!username || !password || !email) {
            res.status(400).json({
                message: "Please provide username, password, email",
            });

            return;
        }

        // Check if the user already exists
        const existUser = await User.findOne({
            where: {
                email: email,
            },
        });

        if (!existUser) {
            // insert into Users table
            await User.create({
                username: username,
                password: bcrypt.hashSync(password, 10), // hashing the password with 10 rounds
                email: email,
            });
            res.status(200).json({
                message: "User registered successfully",
            });
        } else {
            res.status(400).json({
                message: "User already registered with this email",
            });
        }
    }

    // This method login the user
    static async loginUser(req: Request, res: Response) {
        const { email, password } = req.body;
        if (!email || !password) {
            res.status(400).json({
                message: "Please provide email and password",
            });
        }

        // Check if the user exists
        const existUser = await User.findOne({
            where: {
                email: email,
            },
        });
        if (!existUser) {
            res.status(400).json({
                message: "User not found",
            });
            return;
        }
        // Check if the password is correct
        const isPasswordValid = bcrypt.compareSync(password, existUser.password);
        if (!isPasswordValid){
            res.status(400).json({
                message: "Invalid password",
            })
        }
        // If everything is fine, return the user data
        res.status(200).json({
            message: "User logged in successfully",
        });
    }
}

export default AuthController;
